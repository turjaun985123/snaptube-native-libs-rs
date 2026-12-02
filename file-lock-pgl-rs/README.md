# file-lock-pgl-rs

A pure-Rust, zero-dependency port of ByteDance Pangle's
**`libfile_lock_pgl.so`** — the tiny GeckoX file-lock library shipped
in the SnapTube APK — reverse-engineered statically (readelf census +
Capstone disassembly of every exported function + androguard dex
analysis) and reimplemented from the recovered behaviour. No
`unsafe` (`#![forbid(unsafe_code)]`), no crates.

**Verification status: UNVERIFIED — awaiting CI.** Per the project's
standing rule, nothing in this crate was compiled or tested locally;
the test suites under `tests/` were written but not run. GitHub Actions
is the source of truth for build/test/clippy verdicts. This applies
equally to the inter-process additions (§4.1), which are write-only
pending their first CI run.

## 1. ELF census (arm64, `lib/arm64-v8a/libfile_lock_pgl.so`)

- 6,312 bytes, ELF64 AArch64, stripped, BuildID
  `d110cb6f3edbb540992a7a4e54f02565ad48acba`, SONAME
  `libfile_lock_pgl.so`, Android clang 11.0.5 / LLD 11.0.5,
  stack-protector instrumented.
- NEEDED: `liblog.so`, `libm.so`, `libdl.so`, `libc.so`.
- 16 dynsyms: 9 imports, 6 defined JNI exports, no `JNI_OnLoad`.
- Imports: `open close fcntl strerror __errno __android_log_print
  __stack_chk_fail __cxa_finalize __cxa_atexit`. Note: **`fcntl` is
  the only locking syscall — there is no `flock` import**, which
  settles the locking flavour (below).

### Exports (all of them)

| address | size | symbol |
|---:|---:|---|
| 0x0a48 | 212 | `Java_..._utils_FileLock_nLockFile` |
| 0x0b1c | 212 | `Java_..._utils_FileLock_nUnlockFile` |
| 0x0bf0 | 108 | `Java_..._utils_FileLock_nTryLock` |
| 0x0c5c | 216 | `Java_..._utils_FileLock_nLockFileSegment` |
| 0x0d34 | 184 | `Java_..._utils_FileLock_nGetFD` |
| 0x0dec | 116 | `Java_..._utils_FileLock_nRelease` |

(`...` = `com_bykv_vk_openvk_preload_geckox`.)

## 2. Recovered behaviour — POSIX `fcntl` record locks, not `flock`

Every lock function builds the same 32-byte `struct flock` on the
stack (`l_whence = SEEK_SET`, `l_pid = -1` — a quirk: the field is
ignored for `F_SETLK*` and overwritten by the kernel) and calls
`fcntl(fd, cmd, &flock)`:

```c
// nLockFile(fd):        flock{type=F_WRLCK(1), start=0, len=0}, cmd=F_SETLKW(7)  blocking
// nUnlockFile(fd):      flock{type=F_UNLCK(2), start=0, len=0}, cmd=F_SETLK(6)
// nTryLock(fd) -> bool: flock{type=F_WRLCK(1), start=0, len=0}, cmd=F_SETLK(6)
//     return (~fcntl_result) >> 31;        // 1 on success, 0 on failure — never throws
// nLockFileSegment(fd, int start):
//     flock{type=F_WRLCK(1), start=(long)start /*sign-extended*/, len=1}, cmd=F_SETLKW(7)
//     -> blocks to lock exactly ONE byte at `start`
// int nGetFD(JNIEnv*, jclass, jstring path) {
//     const char *p = GetStringUTFChars(path);
//     int fd = open(p, O_RDWR|O_CREAT|O_CLOEXEC /*0x80042*/, 0666);
//     ReleaseStringUTFChars(path, p);
//     if (fd < 0) throw RuntimeException(strerror(errno)), return -1;
//     return fd;
// }
// void nRelease(fd) { if (close(fd) == -1) throw RuntimeException(strerror(errno)); }
```

Failure handling in `nLockFile` / `nUnlockFile` / `nLockFileSegment`
(the three are instruction-for-instruction clones apart from cmd,
type, and log string): on a negative `fcntl` result, log
(`__android_log_print(3, "FileLock", "Lock Failed:type = %d",
flock.l_type)` — the unlock clone's format string is
`" UnLock Failed:type = %d"`, leading space in the original), then
throw `java/lang/RuntimeException` with `strerror(errno)`. All three
are `void`: a failed blocking lock surfaces only as the exception.

Consequences of the `fcntl` choice, all inherited from POSIX record
locks: locks are per-process (associated with the open file
description), conflict only against *other* processes'/descriptions'
write locks, are released when the fd closes (`nRelease`), and a
segment lock covers exactly the bytes named — here, one byte.

## 3. Java caller verdict

**Found, in `classes.dex`:**
`com.bykv.vk.openvk.preload.geckox.utils.FileLock` (androguard
census; `<clinit>` holds the `file_lock_pgl` load string — the only
`_pgl` library name in any dex string pool). Private static natives,
descriptors exactly as recovered from the disassembly:

```java
private static native int  nGetFD(String path);
private static native void nLockFile(int fd);
private static native void nUnlockFile(int fd);
private static native boolean nTryLock(int fd);
private static native void nLockFileSegment(int fd, int start); // (I I)V — confirms 1-byte segment
private static native void nRelease(int fd);
```

The class wraps them with an `fd` field, a path field, a static
registry `Map`, static factories (obfuscated names `a/b/c(String)`,
`a(String, int)`) and instance `a()`/`b()` methods. The
`nLockFileSegment(I I)V` descriptor independently confirms the
disassembly reading: the second int is the byte offset, and the
length (1) is hard-coded natively.

## 4. Port scope / limits

API mirrors the natives one-to-one: `FileLock::get_fd` (returns the
owning handle instead of a raw fd), `lock_file`, `unlock_file`,
`try_lock`, `lock_file_segment(start)` (exactly 1 byte, blocking),
`release`. Two clearly-marked extensions the original does not have
— `lock_range` / `try_lock_range` — expose the same registry for
arbitrary ranges, plus `holds_any_lock` for inspection.

**The lock-model gap, precisely.** Safe std Rust has no `fcntl`,
and this crate forbids `unsafe` (so no libc calls), so the
original's kernel locks are *modelled* by a process-wide registry
(`Mutex<HashMap<canonical path, Vec<segment>>>` + `Condvar`):

- Conflict rules match POSIX `F_WRLCK` semantics among handles from
  this crate in this process: overlapping ranges owned by different
  handles conflict; same-owner ranges never do; `len == 0` means
  "to EOF"; blocking locks wait on the condvar (the `F_SETLKW`
  analogue); `try_lock` checks once and returns `false` on
  contention, never an error (the native returns a boolean the
  same way).
- **Not reproduced by the model:** inter-process exclusion. The
  original's kernel locks exclude *any other process*; the
  registry cannot see, block, or be blocked by other processes or
  by non-crate code in the same process. Whole-file inter-process
  exclusion *is* now available, via a different mechanism — see
  §4.1 — but byte-range inter-process locking remains impossible
  in safe std Rust, so `FileLock` alone is **not** a drop-in
  replacement for the native library across processes.
- Keying is by canonical path rather than inode: two different
  hard links to one file would be one lock target for the kernel
  but two registry keys here.
- Error surface: the natives throw `RuntimeException(strerror)` on
  kernel failures (e.g. bad fd). With an owned `File` handle those
  failures cannot occur, so the model's lock operations are
  infallible; only `get_fd` (open) returns `io::Error`. Likewise
  `nRelease`'s throw-on-close-failure has no equivalent (std
  drop-close is silent).
- `l_pid = -1` and the log lines are native-side quirks with no
  port counterpart.

### 4.1 Inter-process locking: the flock-style whole-file path

Rust 1.89 stabilised file locking in std (`File::lock`,
`File::try_lock`, `File::lock_shared`, `File::try_lock_shared`,
`File::unlock` — `flock(2)` on Unix, `LockFileEx` on Windows), so
the whole-file subset of the original's behaviour no longer needs
modelling. The crate exposes it as **`InterProcessFileLock`** (open
with the same flags as `nGetFD`, or wrap an existing `File` with
`from_file`) plus the RAII **`InterProcessLockGuard`**: the lock is
released by `guard.unlock()` or by dropping the guard, and in any
case when the open file description is closed. This raises the
crate's `rust-version` to 1.89. The recovered `fcntl` model above
is unchanged and remains the only home of the byte-range
operations.

**Mapping — original operation → inter-process path:**

| original (fcntl) | inter-process (`InterProcessFileLock`) | verdict |
|---|---|---|
| `nGetFD(path)` | `InterProcessFileLock::open(path)` (same `O_RDWR\|O_CREAT` flags) | maps |
| `nLockFile` (blocking `F_WRLCK`, whole file) | `lock_exclusive()` (blocking `LOCK_EX`) → guard | maps, whole-file exclusive among flock-style users |
| `nTryLock` (non-blocking, returns bool) | `try_lock_exclusive()` (non-blocking `LOCK_EX`) | maps, but richer errors: contention is `TryLockError::WouldBlock`, real failures are `TryLockError::Error(e)`; the native folds both into `false` |
| `nUnlockFile` (`F_UNLCK`, whole file) | `guard.unlock()`, or drop the guard (`File::unlock`) | maps |
| `nRelease` (`close(fd)`) | drop the `InterProcessFileLock` / its `File` | maps with different release semantics — see close-release below |
| `nLockFileSegment(fd, start)` (blocking, exactly 1 byte, `l_len = 1` quirk) | — | **cannot map.** flock-style locks have no byte ranges; segment locking stays in-process-model-only on `FileLock` |
| extensions `lock_range` / `try_lock_range` (arbitrary ranges) | — | **cannot map**, same reason; model-only |
| — (original only ever takes `F_WRLCK`) | `lock_shared()` / `try_lock_shared()` (`LOCK_SH`) | extension the original does not have: shared locks coexist with each other and exclude exclusive locks |

**flock-style vs fcntl semantics — the differences that matter:**

- **Owner identity.** `fcntl` record locks are associated with a
  *process*: a process never conflicts with its own locks, however
  many descriptors it holds, and its locks on overlapping ranges
  merge, split, and convert in place. flock-style locks are
  associated with an *open file description*: two independent
  opens of the same file — even in the same process — are separate
  owners and conflict, while descriptors duplicated from one open
  (`dup`, `fork` inheritance, `File::try_clone`) share one owner.
  (This is also why the inter-process tests need no child
  processes: a second open in-process is already a second owner.)
- **Close-release.** `fcntl`: closing *any* descriptor a process
  has open for a file releases *all* of that process's record
  locks on the file — the classic POSIX footgun, and the reason
  the original's `nRelease` drops its locks. flock-style: a lock
  is released only when *every* descriptor referring to its open
  file description has been closed (or on explicit unlock);
  closing an unrelated separate open has no effect on it.
- **No deadlock detection.** Blocking `fcntl` (`F_SETLKW`) is
  deadlock-detected by the kernel (`EDEADLK`); blocking flock is
  not — two processes locking two files in opposite order hang.
- **No interaction between the two families on Linux.** flock and
  `fcntl` locks on a local filesystem do not see each other at
  all. The mapping above is therefore a *functional* equivalence
  for programs whose participants all use the flock-style path —
  it is **not** wire-compatible with the native library: a process
  still using `libfile_lock_pgl.so`'s `fcntl` whole-file lock will
  not exclude an `InterProcessFileLock` holder, nor be excluded
  by one. Migrating callers must move together.
- Both families are advisory: they constrain only other lock
  users, never plain reads/writes.

## 5. Tests

`tests/semantics.rs` — written, **not run** (UNVERIFIED — awaiting
CI): get_fd creates the file; try_lock exclusion between two
handles and re-acquisition after unlock; whole-file lock/unlock;
1-byte segment locks (disjoint bytes coexist, same/overlapping byte
conflicts, whole-file try-lock conflicts with a held segment);
same-owner re-locking; release frees the lock; blocking
`lock_file` demonstrably waits (worker thread + timed channel)
until unlock; different files never conflict.

`tests/inter_process.rs` — written, **not run** (UNVERIFIED —
awaiting CI): the flock-style path of §4.1, exercised through two
or more independent opens of one file in the same process (which
flock treats as separate lock owners, so no child processes are
needed): open creates the file; a second handle's
`try_lock_exclusive` returns `WouldBlock` while the first guard is
held and succeeds after the guard is dropped; explicit
`guard.unlock()` releases; shared locks (both `try_lock_shared`
and blocking `lock_shared`) coexist while a third handle's
exclusive attempt is refused; an exclusive lock blocks both shared
and exclusive attempts; blocking `lock_exclusive` in a worker
thread demonstrably waits until the held guard is dropped;
different files never conflict.

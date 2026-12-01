# file-lock-pgl-rs

A pure-Rust, zero-dependency port of ByteDance Pangle's
**`libfile_lock_pgl.so`** — the tiny GeckoX file-lock library shipped
in the SnapTube APK — reverse-engineered statically (readelf census +
Capstone disassembly of every exported function + androguard dex
analysis) and reimplemented from the recovered behaviour. No
`unsafe` (`#![forbid(unsafe_code)]`), no crates.

**Verification status: UNVERIFIED — awaiting CI.** Per the project's
standing rule, nothing in this crate was compiled or tested locally;
the test suite under `tests/` was written but not run. GitHub Actions
is the source of truth for build/test/clippy verdicts.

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

**The lock-model gap, precisely.** Safe std Rust has no `fcntl` /
`flock`, and this crate forbids `unsafe` (so no libc calls), so the
kernel locks are *modelled* by a process-wide registry
(`Mutex<HashMap<canonical path, Vec<segment>>>` + `Condvar`):

- Conflict rules match POSIX `F_WRLCK` semantics among handles from
  this crate in this process: overlapping ranges owned by different
  handles conflict; same-owner ranges never do; `len == 0` means
  "to EOF"; blocking locks wait on the condvar (the `F_SETLKW`
  analogue); `try_lock` checks once and returns `false` on
  contention, never an error (the native returns a boolean the
  same way).
- **Not reproduced:** inter-process exclusion. The original's
  kernel locks exclude *any other process* (and interact with
  `flock(2)` locks per Linux rules); this port cannot see, block,
  or be blocked by other processes or by non-crate code in the
  same process. If two app processes must mutually exclude via a
  lock file, this port is **not** a drop-in replacement — that is
  the one semantic that genuinely requires the syscall.
- Keying is by canonical path rather than inode: two different
  hard links to one file would be one lock target for the kernel
  but two registry keys here.
- Error surface: the natives throw `RuntimeException(strerror)` on
  kernel failures (e.g. bad fd). With an owned `File` handle those
  failures cannot occur, so the port's lock operations are
  infallible; only `get_fd` (open) returns `io::Error`. Likewise
  `nRelease`'s throw-on-close-failure has no equivalent (std
  drop-close is silent).
- `l_pid = -1` and the log lines are native-side quirks with no
  port counterpart.

## 5. Tests

`tests/semantics.rs` — written, **not run** (UNVERIFIED — awaiting
CI): get_fd creates the file; try_lock exclusion between two
handles and re-acquisition after unlock; whole-file lock/unlock;
1-byte segment locks (disjoint bytes coexist, same/overlapping byte
conflicts, whole-file try-lock conflicts with a held segment);
same-owner re-locking; release frees the lock; blocking
`lock_file` demonstrably waits (worker thread + timed channel)
until unlock; different files never conflict.

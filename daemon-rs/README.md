# daemon-rs

A pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` **API model** of
SnapTube's two daemon/keep-alive JNI libraries, `libdaemon_api20.so` and
`libdaemon_api21.so` (arm64-v8a, from the SnapTube APK under
`~/workspace/snaptube-re/apk/`). One crate covers both variants — and,
since Workstream 9, also implements a real working daemon lifecycle
mirroring the api21 model (see §8).

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the project's standing rule, this crate was written without any
> local build or test run. The unit/integration tests in `src/lib.rs`
> and `tests/api_surface.rs` are written but **have not been executed
> locally**; they are to be run by GitHub Actions. No claim is made
> here that the tests pass or that clippy is clean.

> **Port scope / safety posture.** The native libraries' real work is
> Android process manipulation (`fork`, `execlp`, `kill(pid, SIGTERM)`,
> `flock`, inotify). The original port implemented the recovered API
> *semantics* as safe data and pure functions — parameter validation
> with the original messages, the shared string/SDK helpers, the
> `/proc`-scan and victim-filter logic over caller-supplied data, the
> inotify event decoding, and *plan builders* that return the exact
> argv vectors / handshake parameters the native code constructs.
>
> **Workstream 9 addition — a real lifecycle.** The crate now also
> implements a *working* daemon lifecycle mirroring the **api21**
> model, using only safe `std` APIs (see §8): a helper process is
> spawned with `std::process::Command`, single instance is enforced
> with a `std::fs::File` lock, readiness uses indicator files, and
> stop is graceful (a stop indicator the daemon watches for — it
> exits itself). **No signal is sent by default**, preserving the
> api21 posture (api21 has no `kill` import); the one exception,
> `DaemonHandle::terminate` (`Child::kill` on a self-spawned child),
> is explicitly opt-in and documented as such. The api20 model parts
> remain pure data: no `/proc` access, no SIGTERM, no pipe/fork
> supervision is performed for api20.

---

## 1. ELF census

Both files: ELF64 LSB shared object, AArch64, stripped, `BIND_NOW`,
NEEDED `liblog.so, libm.so, libz.so, libc.so, libdl.so` (the `libm`/
`libz` entries are unused boilerplate — no math/zlib imports),
`.comment` = Android clang 19.0.0 (LLD 19.0.0). Static analysis only;
neither library was executed.

| | `libdaemon_api20.so` | `libdaemon_api21.so` |
|---|---|---|
| file size | 10,616 B | 9,928 B |
| BuildID (sha1) | `8212aafe47d3b3ab4b0eb708d4416283d0f94e76` | `75ec5c9c52193a1ac4d3aa2e61097fe83b4a8e63` |
| sha256 | `b020357530b7c55d0ead69bb63fe7cef65e95c04f968e554ebf5329ca4ca530d` | `663610e4c86a1c072a2e06f4c8dc671a82c7a7fc8f4262e02db742fc30cf7455` |
| SONAME | `libdaemon_api20.so` | `libdaemon_api21.so` |
| `.text` | vaddr `0x1314`, 0x9a8 B | vaddr `0x127c`, 0x818 B |
| `.rodata` | vaddr `0xdd8`, 0x1d1 B | vaddr `0xcd8`, 0x22e B |
| dynsym entries | 39 (29 imports + 9 exports + null) | 35 (23 imports + 11 exports + null) |

32-bit siblings also ship in the APK (`lib/armeabi-v7a/`, ELF32 ARM,
7,508 B / 6,984 B) with the same export sets (spot-checked for
api21); this report and port are based on the arm64 builds.

### Exports — api20 (all in `.text`)

| address | size | name |
|---:|---:|---|
| `0x1364` | 396 | `find_pid_by_name` |
| `0x1594` | 276 | `kill_zombie_process` |
| `0x16a8` | 664 | `Java_com_snaptube_ads_keeper_nativ_NativeDaemonAPI20_doDaemon` |
| `0x1940` | 92 | `get_version` |
| `0x199c` | 140 | `str_stitching` |
| `0x1a28` | 100 | `get_context` |
| `0x1a8c` | 216 | `get_package_name` |
| `0x1b64` | 108 | `java_callback` |
| `0x1bd0` | 236 | `start_service` |

Imports (api20): `opendir readdir strcmp fopen fgets fclose sscanf
atoi closedir __vsprintf_chk __android_log_print getpid getppid kill
pipe fork close read execlp __system_property_get strlen malloc
strcpy strcat waitpid exit __cxa_finalize __cxa_atexit
__stack_chk_fail`.

### Exports — api21 (all in `.text`)

| address | size | name |
|---:|---:|---|
| `0x12cc` | 264 | `waitfor_self_observer` |
| `0x13d4` | 60 | `notify_daemon_observer` |
| `0x1410` | 124 | `notify_and_waitfor` |
| `0x148c` | 168 | `lock_file` |
| `0x1534` | 484 | `Java_com_snaptube_ads_keeper_nativ_NativeDaemonAPI21_doDaemon` |
| `0x1718` | 92 | `get_version` |
| `0x1774` | 140 | `str_stitching` |
| `0x1800` | 100 | `get_context` |
| `0x1864` | 216 | `get_package_name` |
| `0x193c` | 108 | `java_callback` |
| `0x19a8` | 236 | `start_service` |

Imports (api21): `__open_2 malloc inotify_init inotify_add_watch read
__android_log_print free remove open usleep flock
__system_property_get atoi __stack_chk_fail strlen strcpy strcat
fork waitpid execlp exit __cxa_finalize __cxa_atexit`.

There is no `JNI_OnLoad` in either library; the single JNI entry per
library is found by name mangling. Notably, neither library imports
`ReleaseStringUTFChars` — the `GetStringUTFChars` results in
`doDaemon` are never released (a leak in the originals, recorded
here, not reproduced).

Shared helpers are effectively identical in both builds:
`get_version` (92 B), `str_stitching` (140 B), `get_context` (100 B),
`get_package_name` (216 B), `java_callback` (108 B) and
`start_service` (236 B) have the same sizes and the same recovered
logic; only their addresses differ.

---

## 2. Java side (classes4.dex, androguard DEX-only parse)

```java
package com.snaptube.ads.keeper;

class NativeDaemonBase {                       // super: Object
  protected Context mContext;                  // read natively by get_context
  NativeDaemonBase(Context ctx);
  public void onDaemonDead() { /* overridden by subclasses' users */ }
}

package com.snaptube.ads.keeper.nativ;

class NativeDaemonAPI20 extends NativeDaemonBase {
  static { /* System.loadLibrary("daemon_api20") — name in dex strings */ }
  public native void doDaemon(String, String, String);          // 3 args
}
class NativeDaemonAPI21 extends NativeDaemonBase {
  static { /* System.loadLibrary("daemon_api21") */ }
  public native void doDaemon(String, String, String, String);  // 4 args
}
```

Surrounding framework in the same dex (context, not ported):
`DaemonClient` (implements the obfuscated interface `o.us4`,
holds `DaemonConfigurations`), `DaemonApplication`
(`attachBaseContextByDaemon`), `DaemonConfigurations` with
`DaemonConfiguration{PROCESS_NAME, RECEIVER_NAME, SERVICE_NAME}` and
`DaemonListener{onDaemonAssistantStart, onPersistentStart,
onWatchDaemonDaed}` (sic), plus `KeeperService`, `KeeperReceiver`,
`StubService`, `StubReceiver`, `DaemonCrashInspector`. The dex also
contains the config key string `key.mars_daemon_enable` and the
process-name string `mars_d` appears natively (below) — this is the
well-known **MarsDaemon** design. Release-dex method parameter names
are not present, so the Rust parameter names are assigned **by native
role** (from the disassembly), not from Java source names.

Which variant runs is a Java-side choice by SDK level (the class
split itself is the evidence: an `API20` and an `API21` class, and
api21's native design — file locks surviving process death — is the
post-API-20 replacement for api20's pipe design). The exact Java
selection code sits in obfuscated classes (`com.snaptube.ads.keeper.a/c`)
and was not fully deobfuscated; treat the SDK<21 / SDK≥21 split as
strongly indicated, not byte-proven.

---

## 3. api20 — recovered behaviour

### `doDaemon(env, thiz, s1, s2, s3)` @ `0x16a8`, returns `void`

1. If any of `s1..s3` is NULL → log (prio 6, tag `Daemon`)
   `native doDaemon parameters cannot be NULL !` and return.
2. `GetStringUTFChars` (JNI vtable `0x548`) × 3 → `p1, p2, p3`
   (never released).
3. `kill_zombie_process("mars_d")`.
4. `pipe()` → pipe1; on failure log `pipe1 create error`, return.
   `pipe()` → pipe2; on failure log `pipe2 create error`, return.
5. Format all four descriptor numbers with `"%d"`
   (`__vsprintf_chk` wrapper at `0x14f0`).
6. `fork()`:
   * **Child** (`0x18dc`): `execlp(p3, "mars_d", "-p", p1, "-s", p2,
     "-p1r", fd(pipe1.read), "-p1w", fd(pipe1.write),
     "-p2r", fd(pipe2.read), "-p2w", fd(pipe2.write), NULL)`.
     If `execlp` returns, the child falls back into the epilogue and
     returns from `doDaemon` (no `_exit` — a quirk of the original).
   * **Parent**: `close(pipe1.write)`, `close(pipe2.read)`, then one
     blocking `read(pipe1.read, buf, 100)`; when it returns, log
     (prio 6) `Watch >>>>CHILD<<<< Dead !!!` and
     `java_callback(env, thiz, "onDaemonDead")`.
   * `fork` failure (< 0): just returns.

No file named `mars_d` exists in the APK outside `lib/` (checked);
the executable path is whatever Java passes as `p3`.

### `find_pid_by_name(name, out_pids)` @ `0x1364` → count

`opendir("/proc")`; for each entry: skip if `strcmp(entry, "..")`-style
non-numeric — concretely the code skips `".."` by strcmp and any
entry whose first byte is not an ASCII digit (a
`entry[0]-':'` unsigned test). For numeric entries it builds
`/proc/%s/cmdline` (via the `__vsprintf_chk` wrapper), `fopen(..., "r")`,
`fgets(buf, 0x7ff, f)`, `fclose`; then `sscanf(buf, "%[^-]", tmp)` —
the process name is the cmdline prefix **up to the first `-`** — and
on `strcmp(tmp, name) == 0` appends `atoi(entry)` to `out_pids`.
Finally writes a terminating `0` at `out[count]` and returns `count`.
(If the scanset matches zero characters `sscanf` returns 0 and the
native code compares an uninitialised buffer; the Rust model treats
that case as no-match — see `scanset_name_prefix`.)

### `kill_zombie_process(name)` @ `0x1594`

Calls `find_pid_by_name` into a stack array, logs (prio 3)
`zombie process name is %s, and number is %d, killing...`, then for
each found pid with `pid >= 2`, `pid != getpid()`, `pid != getppid()`:
`kill(pid, 15 /* SIGTERM */)`; logs (prio 3)
`kill zombie successfully, zombie`s pid = %d` or (prio 6)
`kill zombie failed, zombie`s pid = %d`.

### Shared helpers

* `get_version()` @ `0x1940`: `__system_property_get("ro.build.version.sdk", buf)`
  then `atoi(buf)`.
* `str_stitching(a, b, c)` @ `0x199c`: malloc `len(a)+len(b)+len(c)+1`,
  `strcpy`+2×`strcat`; NULL on malloc failure.
* `get_context(env, thiz)` @ `0x1a28`: `GetObjectClass` (`0xf8`),
  `GetFieldID(cls, "mContext", "Landroid/content/Context;")` (`0x2f0`),
  tail-call `GetObjectField` (`0x2f8`).
* `get_package_name(env, ctx)` @ `0x1a8c`: via `get_context` chain —
  `GetMethodID(ctx_cls, "getPackageName", "()Ljava/lang/String;")`
  (`0x108`), `CallObjectMethod` (`0x110`), `GetStringUTFChars`.
* `java_callback(env, thiz, name)` @ `0x1b64`: `GetObjectClass`,
  `GetMethodID(cls, name, "()V")`, tail-call `CallVoidMethod` (`0x1e8`).
* `start_service(pkg, service)` @ `0x1bd0`: `fork()`; parent
  `waitpid(child, NULL, 0)`; child: `component =
  str_stitching(pkg, "/", service)`; `sdk = get_version()`; if
  `sdk > 16 || sdk == 0`:
  `execlp("am","am","startservice","--user","0","-n",component,NULL)`
  else `execlp("am","am","startservice","-n",component,NULL)`;
  child ends with `exit(0)` if exec fails or args are NULL.
  (`start_service`, `get_context`, `get_package_name` are **not**
  called from api20's `doDaemon` — they are exported for the daemon
  executable side of the design.)

---

## 4. api21 — recovered behaviour

### `doDaemon(env, thiz, s1, s2, s3, s4)` @ `0x1534`, returns `void`

1. If any of `s1..s4` is NULL → log (prio 6) `parameters cannot be NULL !`
   (no `native ` prefix — a literal difference from api20), return.
2. `GetStringUTFChars` × 4 → `lock1, lock2, ind1, ind2` (never released).
3. **Own-lock phase:** `lock_file(lock1)`; while it fails: log (prio 3)
   `Persistent lock myself failed and try again as %d times` with
   N = 1, then 2, `usleep(10000)` between attempts — 3 attempts
   total. After the 3rd failure: log `try again as 3 times`,
   `usleep(10000)`, log (prio 6) `Persistent lock myself failed and exit`,
   return. (Despite the wording it *returns*; it does not `exit()`.)
4. **Handshake:** `notify_and_waitfor(ind1, ind2)` (below).
5. `lock_file(lock2)`; if it **fails**, return silently. If it
   **succeeds** — i.e. the peer's lock is free, so the peer is dead —
   log (prio 6) `Watch >>>>DAEMON<<<<< Daed !!` (sic: `Daed`, five `<`),
   `remove(ind1)`, and `java_callback(env, thiz, "onDaemonDead")`.

### `lock_file(path)` @ `0x148c` → 1/0

Log (prio 3) `start try to lock file >> %s <<`; `open(path, O_RDONLY)`
(`__open_2(path, 0)`), if that fails `open(path, O_CREAT, 0o400)`;
`flock(fd, 2 /* LOCK_EX */)`; log `lock file success  >> %s <<`
(prio 3) → return 1, or `lock file failed >> %s <<` (prio 6) →
return 0. The descriptor is never closed in the original (the lock
is held by keeping the fd open for the process lifetime).

### `notify_and_waitfor(own_ind, peer_ind)` @ `0x1410`

Ensure `own_ind` exists (`open(own_ind, 0)`; on failure
`open(own_ind, O_CREAT, 0o600)`); then poll `open(peer_ind, 0)`
every `usleep(1000)` (1 ms) until it exists; `remove(peer_ind)`;
log (prio 6) `Watched >>>>OBSERVER<<<< has been ready...`.

### `waitfor_self_observer(path)` @ `0x12cc` (export, not called by `doDaemon`)

If `open(path, 0)` fails → log (prio 6)
`Watched >>>>OBSERVER<<<< has been ready before watching...`, return.
Else `malloc(16)` (failure → log `malloc failed !!!`),
`inotify_init()` (failure → log `inotify_init failed !!!`),
`inotify_add_watch(fd, path, 0xfff /* IN_ALL_EVENTS */)` (failure →
log `inotify_add_watch failed !!!`), then loop `read(fd, ev, 16)`
until an event with `ev.mask == 4` (`IN_ATTRIB`, exact equality)
arrives; log (prio 6) `Watched >>>>OBSERVER<<<< has been ready...`,
`free`, return.

### `notify_daemon_observer(flag, path)` @ `0x13d4` (export)

Tests only the low byte (`tst w0, #0xff`): if `flag & 0xFF != 0` →
tail-call `remove(path)`. Else spin `open(path, 0)` until the file
exists, then `remove(path)`.

### Shared helpers

Identical logic to api20's: `get_version` @ `0x1718`,
`str_stitching` @ `0x1774`, `get_context` @ `0x1800`,
`get_package_name` @ `0x1864`, `java_callback` @ `0x193c`,
`start_service` @ `0x19a8` (same `am startservice` argv rule,
SDK > 16 or == 0 → `--user 0`).

---

## 5. The api20 ↔ api21 difference (the headline diff)

Same product, same Java base class, same six shared helpers — the
**watching mechanism is completely replaced**:

| aspect | api20 | api21 |
|---|---|---|
| `doDaemon` arity | 3 Strings | 4 Strings |
| core idea | spawn a daemon executable and watch it over pipes | two processes hold `flock`s on each other's lock files and signal via indicator files |
| first action | `kill_zombie_process("mars_d")` — scans `/proc`, SIGTERMs same-named leftovers | `lock_file(own)` with 3 attempts, 10 ms apart |
| process creation in `doDaemon` | `pipe`×2 + `fork` + `execlp` of arg-3 path | none (no `fork`/`pipe`/`execlp` imports used by `doDaemon`) |
| death detection | parent blocks on `read(pipe1.read, 100)`; EOF/return ⇒ child dead | peer lock becoming acquirable ⇒ peer dead; plus inotify (`IN_ATTRIB`) in the observer export |
| unique imports | `opendir readdir fopen fgets fclose sscanf closedir pipe close read kill getpid getppid __vsprintf_chk` | `inotify_init inotify_add_watch flock open __open_2 remove usleep free` |
| unique exports | `find_pid_by_name`, `kill_zombie_process` | `waitfor_self_observer`, `notify_daemon_observer`, `notify_and_waitfor`, `lock_file` |
| NULL-params log | `native doDaemon parameters cannot be NULL !` | `parameters cannot be NULL !` |
| dead-peer log | `Watch >>>>CHILD<<<< Dead !!!` | `Watch >>>>DAEMON<<<<< Daed !!` (sic) |
| callback | `onDaemonDead()V` via `java_callback` | same |

In short: api20 is the pre-Android-5.0 design (a native child
executable, `mars_d`, supervised through inherited pipe fds passed
as decimal argv strings); api21 is the Android-5.0+ design (no child
process at all — mutual `flock` + indicator-file handshake between
the app's two processes, with inotify for the observer side). That
matches the class names and the API-21 boundary in Android (where
the old daemon-executable approach broke).

## 6. What the Rust port implements

| native piece | Rust model |
|---|---|
| variant identity | `Variant::{Api20, Api21}` + `library_name/soname/jni_class/jni_symbol/do_daemon_arity/do_daemon_descriptor/null_params_message/serves_sdk` |
| NULL check + messages | `DaemonRequest20::from_jni_args`, `DaemonRequest21::from_jni_args` → `ParamError::NullArgument{variant, index}` (first null wins, empties accepted, exactly like the native checks) |
| `str_stitching` | `str_stitching(a, b, c) -> String` |
| `get_version` | `atoi()` (full C semantics) + `sdk_version_from_property()` |
| `start_service` argv | `service_component()` + `am_startservice_argv(sdk, component) -> Vec<String>` (data only) |
| api20 child argv | `api20_child_argv(req, PipeFds) -> Vec<String>` (data only) |
| api20 parent watch | `api20_parent_watch(fds) -> ParentWatch20` (close set, watch fd, 100-byte read) |
| `find_pid_by_name` | `find_pid_by_name(&[ProcEntry], name) -> Vec<i32>` over caller data + `scanset_name_prefix()` |
| `kill_zombie_process` filter | `zombie_victims(pids, self_pid, parent_pid)`; signal kept as the constant `ZOMBIE_KILL_SIGNAL = 15` |
| api21 lock loop | `lock_retry_plan(&[bool]) -> LockPlan` (3 attempts, 10 ms sleeps, give-up after 3rd) + constants `LOCK_FILE_CREATE_MODE = 0o400`, `INDICATOR_FILE_CREATE_MODE = 0o600`, poll/retry delays |
| `notify_daemon_observer` branch | `observer_signal_action(flag) -> ObserverSignalAction` (low byte only) |
| inotify wait | `parse_inotify_event(&[u8]) -> Option<InotifyEvent>`, `event_ends_wait()` (mask == 4 exactly), `INOTIFY_WATCH_MASK = 0xfff` |
| JNI protocol | constants: `LOG_TAG`, `ON_DAEMON_DEAD_METHOD/DESCRIPTOR`, `CONTEXT_FIELD_*`, `GET_PACKAGE_NAME_*`, `SDK_PROPERTY`, log-message constants verbatim (including `Daed`) |

**Not ported, by design:** sending SIGTERM, reading `/proc`, or any
JNI/FFI glue; api20's fork/pipe supervision also remains model-only.
(Fork/exec-equivalent spawning, file locks and file watching *are*
now implemented for the api21 lifecycle — see §8.) Parameter
*roles* for api21's four strings (own/peer lock file, own/peer
indicator file) are assigned from the disassembly call order; the
release dex exposes no parameter names.

## 7. Tests

Written, **not run locally** (CI-only rule — see the status banner):
unit tests in `src/lib.rs` (stitching, `atoi`, variant metadata) and
`tests/api_surface.rs` (19 integration tests: per-variant JNI
surface and NULL-message difference, null-rejection order for both
arities, exact api20 child argv, parent watch plan, scanset/`/proc`
matching rules, zombie victim filter, `am` argv threshold at
SDK 16/17/0, lock plan acquire/retry/give-up/out-of-results, observer
low-byte branch, inotify decoding and mask equality).

`tests/lifecycle.rs` adds end-to-end tests of the real lifecycle
(§8), run by CI against the `daemon-helper` binary target:
start → status `Running` + ready indicator exists → second start
refused with `AlreadyRunning` → graceful stop → daemon exits and
status reports `Stopped`; plus stop-idempotence on a never-started
daemon and the detached-daemon stop path (`stop_daemon` after the
handle is dropped). All synchronisation is polling with generous
(10–15 s) deadlines, never a fixed sleep alone.

## 8. Real daemon lifecycle (Workstream 9)

A working lifecycle mirroring the **api21** design, safe `std` only,
zero dependencies, `#![forbid(unsafe_code)]` throughout. Requires
**Rust ≥ 1.89** (the crate's `rust-version` was raised from 1.74 for
this) because the single-instance lock uses the stabilised
`std::fs::File::lock` / `try_lock` / `unlock` API.

Components:

* **Starter** — `DaemonConfig` + `start_daemon(config) ->
  DaemonHandle`, `daemon_status(config)`, `stop_daemon(config)`.
  The helper command is configurable (`DaemonConfig::command` +
  `args`); the starter appends `--work-dir <dir>` and sets the
  `DAEMON_RS_WORK_DIR` env var.
* **Daemon side** — `run_daemon_loop(work_dir, poll_interval)` in
  the library, driven by two front-ends: the `daemon-helper`
  **binary target** (`src/bin/daemon-helper.rs`, `[[bin]]` in
  `Cargo.toml`) and `examples/daemon_helper.rs`. The binary target
  is the one tests use, because Cargo only provides
  `CARGO_BIN_EXE_<name>` for bin targets — that is why the helper is
  a bin and not only an example.
* **Files** (all inside `DaemonConfig::work_dir`): `daemon.lock`,
  `daemon.ready`, `daemon.stop`, `daemon.pid` (informational only).

### api21 mechanism → implementation / substitution

| api21 native mechanism | This implementation | Honest difference |
|---|---|---|
| `lock_file`: `open` (+`O_CREAT 0o400`) then `flock(LOCK_EX)`, fd held for process lifetime | Daemon opens `daemon.lock` (`create`, mode default) and holds `File::try_lock()` for the whole watch loop; lock auto-releases on process exit, as with `flock` | Non-blocking `try_lock` instead of blocking `flock`; file permissions are the platform default, not `0o400` |
| `doDaemon` own-lock retry loop (3 attempts, `usleep(10000)`) | Single-instance check is a single non-blocking probe: starter's `start_daemon` returns `LifecycleError::AlreadyRunning` if the lock is held; the helper exits with code 3 if it cannot take the lock | No retry loop: with a non-blocking probe a held lock is a definitive "already running", so retrying adds nothing. The recovered retry *plan* remains available as the pure `lock_retry_plan` model |
| `notify_and_waitfor`: create own indicator, poll for peer indicator every `usleep(1000)`, remove peer's | Daemon creates `daemon.ready` after taking the lock; starter polls for `ready exists && lock held` until `ready_timeout` (default 10 s, 25 ms interval) | One-directional handshake (starter ↔ one daemon) instead of the native mutual two-process handshake; poll interval 25 ms instead of 1 ms |
| `waitfor_self_observer`: inotify `IN_ALL_EVENTS` watch, wait for `IN_ATTRIB` | **Polling substituted for inotify**: the daemon polls for `daemon.stop` every 25 ms; the starter polls status the same way | `std` has no inotify binding and the crate is zero-dependency, so inotify is not used. The file-based protocol is equivalent; latency is bounded by the poll interval instead of being event-driven |
| Peer-death detection: peer's lock becomes acquirable ⇒ peer dead (+ `remove(ind1)`, `onDaemonDead` callback) | `daemon_status` reports `Running` only while the lock is held *and* the ready indicator exists; lock-free + indicator = `Stale`, neither = `Stopped`. `DaemonHandle::status` additionally checks child liveness via `Child::try_wait` | No JNI callback exists in this port; status is polled by the caller instead of pushed via `onDaemonDead`. Arbitrary-pid liveness is not probed (no safe `std` API; no `/proc` reads) — only self-spawned children are checked |
| No `kill` anywhere in api21; daemons exit on their own | Graceful stop only: starter writes `daemon.stop`; the daemon sees it, removes `daemon.ready`/`daemon.pid`, and exits itself. `DaemonHandle::stop` / `stop_daemon` just wait (with timeout) | — (posture preserved) |
| — (no native equivalent) | `DaemonHandle::terminate()` → `Child::kill()` on the self-spawned child | **Explicit opt-in only**, never called by the start/stop paths; exists for callers whose graceful stop timed out. Documented here and in its rustdoc as a deviation from the api21 posture |
| api20's `fork` + `execlp("mars_d", …)` | `std::process::Command` spawn of the configured helper | Safe `std` spawn replaces raw fork/exec; used to launch the api21-style helper, not to reproduce api20's pipe protocol (api20 remains a pure model) |

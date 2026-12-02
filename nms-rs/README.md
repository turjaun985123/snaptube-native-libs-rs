# nms-rs

A pure-Rust, zero-dependency, API-level port of **`libnms.so`** — the
native library of ByteDance's **Pangle SSDK** (`com.pgl.ssdk`), as
shipped inside the SnapTube APK (arm64 build: 302,248 bytes,
SHA-256 `c3708e40e93f33b30595c5e19ee1328a7ab62e98050849c798035bba6ade03de`,
BuildID `6c328d8e04db462de603440cbeacc709fd4ce181`).

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the user's CI-only rule, nothing in this crate was compiled or
> tested locally. The tests are written and ship with the crate; they
> will be executed by GitHub Actions (`cargo test` + `cargo clippy`
> per crate). No test result is claimed here.

## Identification verdict

**`libnms.so` is the native half of the ByteDance Pangle advertising
SDK's SSDK component** — `com.pgl.ssdk`, the SDK's device-signal /
security collector (token, device fingerprint "feature hash", boot id,
reporting) that sits behind the public Java facade
`com.pgl.ssdk.ces.out.PglSSManager`. It is **not** a SnapTube-authored
library and has nothing to do with media playback.

What "nms" expands to was **not recovered** — no string in the binary
or the DEX spells it out, and this README does not guess. The name is
simply the load name the SSDK's own loader is handed (see below).

### Evidence (all from the APK on disk, static analysis only)

1. **The library names its own Java class.** The only
   application-specific plaintext string in the `.so` is
   `com.pgl.ssdk.ces.a` (`.rodata`, vaddr `0xb502`) — the JNI class.
   The `.comment` section shows it was built with a ByteDance-internal
   toolchain: `clang version 9.0.0 (gitlab@git.byted.org:security/android-ndk-llvm.git …)`
   alongside Android clang 14.0.7 / LLD 14.0.7.
2. **Embedded version tag:** `0.6.11.30.08 by CZL` and `by lizhi.czl`
   (file offset `0x15910`) — an internal SSDK build stamp. (This is
   the native build version, *not* the ads SDK version.)
3. **Exactly one native method exists in the whole SSDK.** A full DEX
   census of `com.pgl.ssdk.**` (~90 classes in `classes3.dex`) finds a
   single `native` method:
   `private static native Object com.pgl.ssdk.ces.a.meta(int, android.content.Context, Object)`.
   The ELF agrees: the *only* defined dynamic export is `JNI_OnLoad`
   (no `Java_…` symbols at all — registration is dynamic).
4. **The loader names the library.** `com.pgl.ssdk.ces.b`'s factory
   executes `const-string "nms"` → `com.pgl.ssdk.av.b(Context, "nms")`.
   `com.pgl.ssdk.av` is the SSDK's own `.so` extractor/loader (it opens
   the APK as a `ZipFile`, finds entries, and loads from a file) — a
   ReLinker-style loader, which is why no literal
   `System.loadLibrary("nms")` / `"nms"` string appears in the DEX
   string pool dumps.
5. **The public Java facade is a security-signal API**, not media:
   `PglSSManager.getToken()`, `getFeatureHash(String, byte[])`,
   `getSofChara()`, `getECForBidding()`, `reportNow(String, Map)`,
   `checkEventVirtual(MotionEvent)`, `setDeviceId`, `setGaid`, and
   `PglSupport.getBootid()`.
6. **SSDK endpoints in the DEX string pool:**
   `/ssdk/sd/token?os=android&app_id=` and
   `/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2&mode=1&app_ver=` — the
   second dates the bundled Pangle ads SDK to `8.1.0.0.overseas-rc.2`
   and matches the Pangle access hosts found elsewhere in the same
   APK (`api16-access-ttp.tiktokpangle.us`,
   `api16-access-ttp-b.tiktokpangle.us`). The library sits in the APK
   next to the other Pangle native libs (`libpglarmor.so`,
   `libtt_ugen_layout.so`, `libbuffer_pgl.so`, `libfile_lock_pgl.so`).
7. **Native imports fit a device-signal collector:** `__system_property_find/read/get`,
   `fopen/fgets/sscanf/stat/lstat/fread` (i.e. reading `/proc`,
   `/system` and device files), `time/clock_gettime`, `pthread_self` —
   and nothing else: no sockets, no codec/media APIs, no JNI besides
   `JNI_OnLoad`. NEEDED is only `liblog/libm/libdl/libc`.
8. **External corroboration (weaker, different build):** a published
   third-party analysis of Pangle SDK 6.5.1.2 (buchodi.com, *“Your
   Duolingo Is Talking to ByteDance”*) lists `libnms.so` (281 KB in
   that version) among the Pangle SDK's four native libraries and
   glosses it as its “networking library”. Our build is a different,
   newer SSDK (302,248 bytes; ads SDK 8.1.0.0) and the in-APK evidence
   above points at the SSDK token/report path specifically; the
   article is cited only as vendor corroboration, not for semantics.

### Dead ends / limits (kept honest)

* **Registration is recovered** (REA/Ghidra audit, 2026-12-02 —
  evidence: `~/workspace/snaptube-re/rea-audit/pglarmor-nms.md`).
  The string decryptor (`FUN_00115304`, ELF 0x15304) is the *same*
  XOR codec as pglarmor's (`dst[i] = src[i] ^ key[i]` while
  `key[i] != 0`). `JNI_OnLoad` (@ `0x157a4`, 296 bytes) XOR-decodes
  the token `"5256"`, converts it with a statically linked
  `strtoll`, and the continuation is computed as
  `0x115A2E − (5256 >> 2)` = ELF 0x1550C, where registration lives:
  `GetEnv` at JNI 1.6 (`0x10006`), `FindClass` on
  `com/pgl/ssdk/ces/a` (stack-built, dots rewritten to slashes in
  place), `NewGlobalRef`, then `RegisterNatives` with exactly
  **1 method** — name `"meta"`, signature
  `(ILandroid/content/Context;Ljava/lang/Object;)Ljava/lang/Object;`,
  function pointer ELF 0x3A0BC. Error returns: `−20` if `GetEnv`
  fails, `−10` if `FindClass`/exception fails, `−3` if
  `RegisterNatives` fails.
* **Per-opcode bodies: RECOVERED in the follow-up audit (below)**
  for the setter/getter family; a bounded residue remains unknown
  and is listed there explicitly — nothing in that residue is
  implemented or guessed.
* `androguard` was **not** actually present in the provided Python
  venv (only `capstone` + `pyelftools` were). The DEX work was done
  with a hand-written minimal DEX parser (header / string, type,
  proto, field, method ids, `class_data`, `static_values`, and a
  bytecode scanner for `const` / `invoke` instructions) — enough to
  enumerate classes, find the single `native` method, decode the
  `njss`/`ces.b` dispatchers, the loader call, and every constant.
* No standalone `"nms"` string exists in any DEX string pool (the
  loader argument is a `const-string` in bytecode, found by decoding,
  not by `strings`).
* One call site (`com.pgl.ssdk.ao.run()`) passes its `meta` code in a
  non-constant register; its code value could not be pinned and is
  omitted from the table rather than guessed.

## ELF census (arm64)

| | |
|---|---|
| Type | ELF64 AArch64 `DYN`, stripped, `BIND_NOW` |
| SONAME | `libnms.so` |
| NEEDED | `liblog.so`, `libm.so`, `libdl.so`, `libc.so` |
| Defined dynsym exports | **`JNI_OnLoad` @ `0x157a4`, 296 bytes — the only one** |
| Undefined dynsyms | 39 libc/libc-adjacent imports (see evidence §7) |
| Sections of note | `.text` 176,668 B @ `0x149a0`; `.rodata` 23,721 B @ `0xb4b0` (largely encrypted blobs + the Base64 alphabet + the JNI class name) |
| armeabi-v7a twin | 197 KB, same shape: sole export `JNI_OnLoad` @ `0xb771`, 236 bytes |

## Java surface (recovered)

```java
// the entire native interface — com/pgl/ssdk/ces/a (classes3.dex)
private static native Object meta(int code, Context ctx, Object arg);
static Object njss(int code, Object arg);   // routes via singleton ces.b, null if uninitialised

// public facade — com/pgl/ssdk/ces/out/PglSSManager
static PglSSManager init(Context, PglSSConfig, String, String, String, String)
static int  getInitStatus();          // 0 OK, 1 UNINITIALIZE, 2 FAIL_SO_MISSING,
                                      // 3 FAIL_SO_LOADFAIL, 4 FAIL_CONTEXT_NULL
static String getLoadError();
String getToken();                    // null unless init OK
String getSofChara();                 // STUB in this build: bytecode returns null
long   getECForBidding();             // STUB in this build: bytecode returns 0
Map    getFeatureHash(String, byte[]);// → native meta(224)
void   reportNow(String scene, Map);  // scene "AdShow" = REPORT_SCENE_ADSHOW; bumps counter
void   checkEventVirtual(MotionEvent);
void   setDeviceId(String); void setGaid(String); void setCustomInfo(Map);

// com/pgl/ssdk/ces/out/PglSupport
static String getBootid();            // = (String) meta(172, null, null)

// com/pgl/ssdk/ces/out/PglSSConfig (+ Builder)
//   appId, collectMode (0 DEFAULT, 1 ML_MINIMIZE),
//   ovRegionType (1 VA, 2 SG, 255 UNKNOWN), adsdkVersion,
//   customInfo keys: key_ads_url_backup, fields_allowed, check_clz,
//   key_ipv6, sec_config, target-idc, key_transfer_host
//   callback: PglSSCallBack.reportSoftDecData(String, String)
```

### The two dispatchers

* `ces.b.b(Context)` (init) and assorted helpers call **`meta`
  directly** with codes `101–115, 152–153, 158–160, 165–167, 171–172,
  223–224, 302–303` — the native-implemented set (constants in
  `src/codes.rs`, each with its call site).
* `njss` → `ces.b.a(int, Object)` is a **Java-implemented switch**
  (codes `120–151, 161, 163, 169–170, 201–206, 236`) whose cases call
  obfuscated collector helpers (`com.pgl.ssdk.ac/ad/ae/af/ag/ah/ak/al/
  u/v/w/x/aa/ab/aj/ax/…`) wrapping Android APIs — device properties,
  telephony, display, settings, etc. The full recovered table is
  `codes::java_dispatch`. These have no Rust equivalent and are
  tabulated, not ported.

## Recovered per-opcode bodies (follow-up audit, 2026-12-02)

The earlier audit stopped at the `meta()` entry stub because
Ghidra's jump-table recovery fails on the trampoline
(`FUN_0013dea4`). This follow-up (Ghidra 12.2 headless decompile of
all 353 functions + offline string decryption) broke through:

1. **The stub's second codec is RC4, not XOR.** The helper the stub
   calls (`FUN_0011c7a4` → core `FUN_0011c3f8`, ELF `0x1C3F8`) is
   textbook RC4: a 256-byte S-box key-scheduled with
   `key[i mod keylen]`, then PRGA XOR. (The audit's "naive XOR does
   not yield ASCII" observation is explained — it was never XOR.)
2. **The `meta` token decrypts to `"38816"`** (cipher @ `0x1008F`,
   5 bytes; key @ `0x10094`, 4 bytes), so the flattened body entry
   is `0x3A749 − (38816 >> 5)` = **ELF `0x3A28C`** — exactly the
   function Ghidra had already carved there (`FUN_0013a28c`,
   ~11 KB), a classic OLLVM flattened state machine over the args
   struct `{env, code, ctx, arg}`.
3. **333 encrypted strings decrypted offline** by replaying both
   codecs (RC4 `FUN_0011c7a4` sites and XOR `FUN_00115304` sites)
   over every decompiled call site: JNI class/method names,
   `/proc/…` paths, system-property names, emulator/hook
   fingerprints, the report-field names, etc. This pins what most
   helper functions do.
4. **Per-opcode dispatch traced** through the state machine: each
   opcode's first states convert the argument with a decompiled
   JNI helper (`FUN_00117998` String→C string via
   `getBytes("utf-8")`; `FUN_00116354` = `strtoll`;
   `FUN_0011826c` = `Integer.intValue()`; `FUN_0011860c` =
   `Boolean.booleanValue()`; `FUN_001162c0` = `strdup`) and store
   it into a distinct global, or call a dedicated helper and box
   its result. The return slot is zeroed on entry, so opcodes with
   no return-object state return `null`.

### Implemented in `src/recovered.rs` (`RecoveredBackend`)

| Code | Recovered body (evidence) |
|---|---|
| 101 | `strtoll(String arg)` → global `0x510E8`; returns null |
| 105 | `strtoll(String arg)` → global `0x510EC`; returns null |
| 102, 103, 104, 106, 107, 108, 109, 111, 115, 152, 153, 159 | String arg → C string stored into a distinct global each (`0x523A0`, `0x523C8`, `0x523D8`, ptr-slots `0x4C588/598/5A0/590`, `0x523D0`, `0x523B0`, `0x523B8`, `0x523C0`, `0x52480`); conversion failure = no store; returns null |
| 114 | `Integer.intValue()` → global `0x523A8`; returns null |
| 165, 166, 167 | `Boolean.booleanValue()` → flag bytes `0x52488/8C/90`; returns null |
| 171 | `FUN_00124efc`: counter `0x50F6C` ++ (both counters reset at 999999); with an arg, stores its C string into `0x522B0` and bumps `0x50F68` (unconvertible arg stores the literal `"!error!"`); returns null |
| 172 | `FUN_0011dfb8` reads up to 36 bytes of `/proc/sys/kernel/random/boot_id` → Java String (fully confirms the caller-pinned boot-id semantics) |
| 303 | `FUN_00128fa8` returns the cached token string (buffer `0x522C8`), loading it via `FUN_00129cdc` from the on-disk cache when empty; the cache *writer* (302) is not ported, so the port models the load via `load_token_cache` |

### Documented but NOT implemented (evidence-bounded)

| Code | What the evidence shows | Why not implemented |
|---|---|---|
| 110 | Java-called, but **no branch exists** in the native dispatch — falls through, returns null | Already the behaviour of both backends |
| 154 | Returns `Long` bitmask from `FUN_00135c40` (integrity table check) after `Debug.isDebuggerConnected` / app-process checks | Runtime/JNI-state dependent |
| 155 | Returns `Boolean`: system-property lookup (`FUN_0011c8e8` ids `0x106C`/`0x1075`) compared against decrypted `"adb"` / `"run"` (`FUN_00139348`) | Android property service dependent; exact property-id → name mapping not fully attributed |
| 156 | Returns `Boolean` byte produced by `FUN_0013ecb0` | Helper is itself a large flattened collector |
| 157 | Returns `String[]` built by `FUN_0013fb14` from decrypted `/sdcard/…` directory lists (`FUN_0013f640`) | Selection logic inside the helper not fully attributed |
| 158 | Calls `FUN_0013dfb0`: stat/read inspection of the file named by the String arg via `/proc/self/fd/%d`, producing a bitmask (bits for uid/gid ≠ 1000, unreadable, content ≠ arg) | Exact return boxing path not fully attributed |
| 160 | Reads two `i32` words from the argument into globals `0x52854/58` (`FUN_0013e358/364`) | Argument's Java type not pinned by any call site |
| 162 | Returns `Integer` environment-check bitmask computed by `FUN_0011f4c0` (zygote SELinux context, emulator properties, …), cached behind a 999999 sentinel | Runtime dependent |
| 200, 601 | Tested by the dispatch but reach no distinct work state | Reserved / no-op in this build |
| 222 | Counter `0x52500` ++; trampolines (`"762167"` token, `FUN_001397d8`) with elements 0/1 of an `Object[]` arg | Target region not decompiled to attributable semantics; no Java call site |
| 223 | `FUN_001361f4`: parses the `byte[]` arg with the `FUN_00125144` parser and returns `Integer` 0 / −1 from the parsed field at `+0x20` | The `FUN_0012667c` parser format is unrecovered |
| 224 | Enters the feature-hash core `FUN_0012b4f4` via the stub `FUN_001359fc` (data tables `0x4C1F0/220`) and returns its `Map` | Core is a second flattened region; its composition was not lifted in this pass |
| 227 | String arg → `FUN_001358c8` (transform via `FUN_0012b3f4` + `FUN_0011c214`, mode 1) into a heap buffer | Transform variant not confirmed (Base64-family, not proven) |
| 301 | Dedicated flattened collector at ELF `0x2917C` (token `"448932"` via `FUN_00129038`); strings include `READ_EXTERNAL_STORAGE`, `/system/bin/app_process`, `ro.serialno`, `8.1.0.0.overseas-rc.2` | 486-line flattened body not fully attributed; no constant Java call site (possibly the unpinned `ao.run()` code) |
| 302 | `FUN_00128d68`: parses the `byte[]` arg (`FUN_00125144`), extracts a length-checked (1–254) string field, caches it as the token (`0x522C8`), returns it as a String (or `Integer(0)` when unchanged), and persists it via `FUN_00129fac` | Same unrecovered parser as 223 |

**What would be needed for the residue:** a lifter for the two
remaining flattened regions (`0x2B4F4`, `0x2917C`), recovery of the
`FUN_0012667c` byte-format parser, or dynamic instrumentation
(Frida on a device/emulator) to observe `meta()` returns per
opcode — none of which is available to this static-only,
CI-only workflow. No behaviour above the evidence line has been
invented: every unimplemented opcode returns `None` (Java `null`)
from both backends.

## Port scope

| Original | This crate |
|---|---|
| `meta()` opcode constants + call sites | `codes` (native set + Java dispatch table) |
| `PglSSConfig` + `Builder`, all constants | `config` (exact DEX values) |
| `PglSSManager` state machine, init-status codes, stub methods (`getSofChara` → `None`, `getECForBidding` → 0), report counter, ready-gating | `manager` |
| `PglSupport.getBootid()` | `manager::get_boot_id` (meta 172) |
| `ces.a.njss` null-unless-initialised routing | `njss` |
| SSDK token/report endpoint templates | `endpoint` (verbatim string shapes) |
| Base64 (standard alphabet table in `.rodata`) | `base64` (RFC 4648 codec) |
| Native `meta()` bodies per opcode | **Partially ported** — the flattened body at ELF `0x3A28C` was recovered in the follow-up audit (see "Recovered per-opcode bodies" above): the setter/getter family (101–171 range, 172, 303) is implemented in `recovered::RecoveredBackend`; the documented residue (154–158, 160, 162, 200, 222–224, 227, 301, 302, 601) stays `None`. The default (`UnavailableBackend`) still returns `None` for everything, exactly as Java behaves when the `.so` is missing/load-fails |
| Java collector switch (`ces.b.a`) internals | **Not ported** — Android-framework wrappers; tabulated in `codes::java_dispatch` only |

Pure Rust, `#![forbid(unsafe_code)]`, zero dependencies.

## Layout

```
Cargo.toml
src/lib.rs       identity constants, MetaValue, NativeBackend, njss
src/codes.rs     meta() opcode tables (native + Java dispatch)
src/config.rs    PglSsConfig / Builder + DEX-exact constants
src/manager.rs   PglSsManager model + get_boot_id
src/recovered.rs RecoveredBackend: evidence-backed meta() opcodes
src/endpoint.rs  /ssdk/sd/token and /ssdk/v2/r path builders
src/base64.rs    RFC 4648 Base64 codec
tests/api.rs     integration tests over the public surface
```

## Verification status

**UNVERIFIED — awaiting CI.** Tests were written but **not run**
locally (CI-only rule): no `cargo test`, `cargo clippy`, or
`cargo build` was executed for this crate. GitHub Actions will run
them; treat every behaviour claim above as *static-analysis-derived*,
not test-confirmed, until CI is green.

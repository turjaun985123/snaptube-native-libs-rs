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

* **Registration is recovered; per-opcode bodies are still unknown.**
  (REA/Ghidra audit update, 2026-12-02 — evidence:
  `~/workspace/snaptube-re/rea-audit/pglarmor-nms.md`.) The string
  decryptor (`FUN_00115304`, ELF 0x15304) is the *same* XOR codec as
  pglarmor's (`dst[i] = src[i] ^ key[i]` while `key[i] != 0`).
  `JNI_OnLoad` (@ `0x157a4`, 296 bytes) XOR-decodes the token
  `"5256"`, converts it with a statically linked `strtoll`, and the
  continuation is computed as `0x115A2E − (5256 >> 2)` = ELF 0x1550C,
  where registration lives: `GetEnv` at JNI 1.6 (`0x10006`),
  `FindClass` on `com/pgl/ssdk/ces/a` (stack-built, dots rewritten to
  slashes in place), `NewGlobalRef`, then `RegisterNatives` with
  exactly **1 method** — name `"meta"`, signature
  `(ILandroid/content/Context;Ljava/lang/Object;)Ljava/lang/Object;`,
  function pointer ELF 0x3A0BC. Error returns: `−20` if `GetEnv`
  fails, `−10` if `FindClass`/exception fails, `−3` if
  `RegisterNatives` fails. The `meta()` implementation at 0x3A0BC is
  an entry stub of the same family (state seeds `0x14` / `0x43`,
  pointer-encoding constant `0x67DF58`) that carries the opcode in an
  args struct into the computed-jump flattened region — so
  **per-opcode semantics remain STILL-UNKNOWN**: the entry mechanism
  is precisely characterised, but no per-opcode body could be
  attributed (Ghidra's jump-table recovery fails on the trampoline).
  The opcode table in this crate is therefore still documented by
  *Java call site*, never by invented meaning. The two exceptions
  pinned by their callers are `172` (boot id) and `224` (feature
  hash).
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
| Native `meta()` bodies per opcode | **Not ported** — the registration of `meta` is fully recovered (see Dead ends), but the per-opcode bodies remain inside the computed-jump flattened region and are still unknown; modelled by the `NativeBackend` trait, whose default (`UnavailableBackend`) returns `None`, exactly as Java behaves when the `.so` is missing/load-fails |
| Java collector switch (`ces.b.a`) internals | **Not ported** — Android-framework wrappers; tabulated in `codes::java_dispatch` only |

Pure Rust, `#![forbid(unsafe_code)]`, zero dependencies.

## Layout

```
Cargo.toml
src/lib.rs       identity constants, MetaValue, NativeBackend, njss
src/codes.rs     meta() opcode tables (native + Java dispatch)
src/config.rs    PglSsConfig / Builder + DEX-exact constants
src/manager.rs   PglSsManager model + get_boot_id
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

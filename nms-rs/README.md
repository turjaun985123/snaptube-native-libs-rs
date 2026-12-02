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
| 303 | `FUN_00128fa8` returns the cached token string (buffer `0x522C8`), loading it via `FUN_00129cdc` from the on-disk cache when empty; the port models the load via `load_token_cache` |
| 154 | **(Workstream 3)** `FUN_00135c40` (ELF `0x35C40`, fully decompiled): `Long` bitmask — bit *i* set iff integrity slot *i* of the `.bss` table at ELF `0x51B70…` differs from its expected constant (`0x100, 0x2F0, 0x3E0, 0x4D0, 0x5C0, 0x6B0, 0x7A0, 0x890, 0x980, 0xA70, 0xB60, 0xC50, 0xD40, 0xE30, 0xF20, 0x10`); slots are written by earlier collectors as `result + base` (slot 8 ← opcode 162's `mask + 0x980`). Ported as the pure `integrity_bitmask_154` over injectable slot state (all-expected by default → 0) |
| 156 | **(Workstream 3)** `FUN_0013ecb0` (ELF `0x3ECB0`): reads three system properties via `__system_property_find`/`read` and sets the result byte (ELF `0x528C0`, boxed `Boolean`) iff `ro.boot.verifiedbootstate` ∈ {`"orange"`, `"red"`} (cipher/key ELF `0x10E80/0x11090` → name, `0x10EDC/0x11044`, `0x10EE4/0x11040`) or `ro.boot.flash.locked` == `"unlocked"` or `ro.boot.vbmeta.device_state` == `"unlocked"` (`0x10EE8/0x11034`). Ported as `unlocked_boot_156` over injectable property inputs |
| 162 | **(Workstream 3)** `FUN_0011f4c0` (ELF `0x11F4C0`): cached (999999 sentinel) `Integer` 6-bit mask — `0x20`: property `persist.vmos.root.enable` == `"1"` (`FUN_0011f6ac`); `0x10`: SDK > 22 (`ro.build.version.sdk` via `FUN_001213c0`) and first line of `/proc/self/attr/prev` starts with SELinux context `u:r:zygote:s0` (`FUN_0011f938`); `0x8`: property `ro.dalvik.vm.native.bridge` exists (`FUN_0011fb24`/`FUN_0011f31c`); `0x4`: `/data/data/com.topjohnwu.magisk` exists (`FUN_0011fc2c`, access F_OK via trampoline nr `0x119`); `0x2`: `/proc/self/mounts` contains `magisk` / `core/mirror` / `core/img` (`FUN_0011fd3c`); `0x1`: any of 24 known `su` paths exists (`FUN_00120200`, list in `recovered::SU_PATHS_162`). Computing it also writes slot 8 of 154's table. Ported as `env_check_bitmask_162` over injectable `EnvCheckInputs`, with the native compute-once caching |
| 223 | **(Workstream 3)** `FUN_001361f4` (ELF `0x361F4`): parses the `byte[]` arg with the recovered protobuf-style parser (below) and returns `Integer(0)` when the parsed field id 3 (message `+0x20`) is zero, `Integer(−1)` when it is non-zero and on any failure (null/wrong-typed arg, parse error) |
| 302 | **(Workstream 3)** `FUN_00128d68` (ELF `0x28D68`): parses the `byte[]` arg; if field id 3 is non-zero or a parse fails → null. Else parses field id 6's bytes payload as a nested message and takes its id-1 string (nested `+0x18`) as the token; token length must be 1–254. Unchanged token (== cache `0x522C8`) → `Integer(0)`; new/changed token → cached, persisted via `FUN_00129fac` (the `Context`-bound file write is modelled by a persist counter), returned as `String` |
| 224 | **(Workstream A, 2026-12-02)** The feature hash — implemented in `src/feature224.rs` behind injectable [`DeviceInputs`]: outer program (bytecode ELF `0x10410`) hashes the `Object[]` arg's String and `byte[]` with the wyhash variant `FUN_00135dc0` (secret at ELF `0xFE58`, seed `FUN_00135d40(0)`), assembles the 81-byte work buffer (hashes + opcode 154's bitmask), and the nested program (ELF `0xF0E0`) PKCS#7-pads it to 96, AES-256-CBC-encrypts it and base64-encodes the 98-byte `[3, mode]`-prefixed result into the returned `String`. **The cipher is AES, not TEA** (see the 224 note in the residue table). Returns `null` until the caller supplies the device-only inputs (Java `njss(0, null)` result, syscall-402 buffer, key/IV material) via `RecoveredBackend::set_device_inputs` |

### Documented but NOT implemented (evidence-bounded)

| Code | What the evidence shows | Why not implemented |
|---|---|---|
| 110 | Java-called, but **no branch exists** in the native dispatch — falls through, returns null | Already the behaviour of both backends |
| 155 | Returns `Boolean`: system-property lookup (`FUN_0011c8e8` ids `0x106C`/`0x1075`) compared against decrypted `"adb"` / `"run"` (`FUN_00139348`) | Android property service dependent; exact property-id → name mapping not fully attributed |
| 157 | Returns `String[]` built by `FUN_0013fb14` from decrypted `/sdcard/…` directory lists (`FUN_0013f640`) | Selection logic inside the helper not fully attributed |
| 158 | Calls `FUN_0013dfb0`: stat/read inspection of the file named by the String arg via `/proc/self/fd/%d`, producing a bitmask (bits for uid/gid ≠ 1000, unreadable, content ≠ arg) | Exact return boxing path not fully attributed |
| 160 | Reads two `i32` words from the argument into globals `0x52854/58` (`FUN_0013e358/364`) | Argument's Java type not pinned by any call site |
| 200, 601 | Tested by the dispatch but reach no distinct work state | Reserved / no-op in this build |
| 222 | Counter `0x52500` ++; trampolines (`"762167"` token, `FUN_001397d8`) with elements 0/1 of an `Object[]` arg | Target region not decompiled to attributable semantics; no Java call site |
| 224 | **Implemented (workstream A)** — see the implemented table above and `notes/opcode224.md` for the full evidence chain. Corrections to the earlier VM-lifter record kept here for the trail: (a) `FUN_0012a380` is **AES key expansion**, not a TEA-family cipher — the S-box at ELF `0xE64E`, the Rcon table at `0xE750`, the 44/52/60 expanded-word counts and the `FUN_0012a97c` round structure (AddRoundKey `FUN_0012a4f4`, SubBytes `FUN_0012a5c8`, MixColumns `FUN_0012a754`) are textbook AES, cross-checked instruction-by-instruction against the Capstone disassembly and against FIPS-197 / SP 800-38A known answers; the block driver `FUN_0012ae68` (no Ghidra body in the CI artifacts — transcribed from disassembly) is AES-CBC with the IV copied from `key_base + 32`. (b) The native result **is** a String (base64), confirming the lifter's finding over the Java `Map` typing. (c) What remains genuinely device-only is parameterised, not blocking: the `njss(0, null)` return value, the syscall-402 buffer contents, and the key/IV base the outer entry-table loop selects (layout `[key 32 ‖ IV 16]` is disassembly-proven; the emulator renders the base as `1` because its loop modelling does not execute that loop). Two documented modelling judgements: the byte[] hash uses the payload's true length (the emulator's length-0 reading is treated as a reused-descriptor artefact), and work-buffer bytes 21..81 are zero as traced (a loop-carried contribution there cannot be excluded). Test-vector oracle: `notes/oracle224.py` (Python transcription validated against FIPS/SP 800-38A and the emulator's seed/hash values) — **not** the VM emulator, which models the cipher as identity |
| 227 | String arg → `FUN_001358c8` (transform via `FUN_0012b3f4` + `FUN_0011c214`, mode 1) into a heap buffer | Transform variant not confirmed (Base64-family, not proven) |
| 301 | Dedicated flattened collector at ELF `0x2917C` (token `"448932"` via `FUN_00129038`); strings include `READ_EXTERNAL_STORAGE`, `/system/bin/app_process`, `ro.serialno`, `8.1.0.0.overseas-rc.2` | 486-line flattened body not fully attributed; no constant Java call site (possibly the unpinned `ao.run()` code) |

### The recovered parser behind 223/302 (workstream 3)

`FUN_0012667c` (ELF `0x2667C`, ~1,400 decompiled lines) is a
protobuf-c-style `message_unpack`. Its descriptor argument points
at a message descriptor whose field array holds `0x48`-byte field
descriptors (`id @ +0x8`, `label @ +0xC`, `type @ +0x10`,
`quantifier_offset @ +0x14`, `offset @ +0x18`, `default_value @
+0x28`, `flags @ +0x30`), with message size @ `+0x28`, field count
@ `+0x30`, and a field-number range map @ `+0x48/+0x50`. Pass 1
scans tag varints (multi-byte tags supported) and validates
framing — wire types 0/1/2/5 only; 3/4/6/7, field number 0,
truncations and length overruns all fail the unpack — recording
each field as a `0x20`-byte record `{id, wire type, descriptor,
value length, data pointer}`. Pass 2 stores each field through
`FUN_00127f70` (ELF `0x27F70`), which *rejects a known field whose
wire type mismatches its declared type* (failing the whole
unpack); unknown field numbers are collected into the message's
unknown-field array (`0x18`-byte records), not rejected. In this
fork's type numbering, types 0 and 13 take the varint32 path
(setter decodes ≤ 5 bytes: four 7-bit groups + the fifth byte
shifted 28 unmasked), type 3 is varint64, 14 is a
length-delimited NUL-terminated string, 15 is length-delimited
bytes (`{len, data}`), and 16 recurses into a nested message.
Both descriptors were read from `.data.rel.ro` relocation
addends in this pass:

* **Outer** (struct @ ELF `0x48700`, entered via wrapper
  `FUN_00125144`): size 96, ids 1–9 (all label 3, flags 0) —
  id 1 type 0 @ `0x18`; id 2 type 0 @ `0x1C`; **id 3 type 13 @
  `0x20`** (the field both callers test); id 4 type 14 @ `0x28`;
  id 5 type 13 @ `0x30`; **id 6 type 15 @ `0x38`** (the bytes
  field 302 descends into); id 7 type 3 @ `0x48`; id 8 type 3 @
  `0x50`; id 9 type 14 @ `0x58`.
* **Nested** (struct @ ELF `0x49738`, via wrapper
  `FUN_001251c0`): size 48 — **id 1 type 14 @ `0x18`** (the
  token string); id 2 type 0 @ `0x20`; id 3 type 3 @ `0x28`.

The port (`src/proto.rs`) models the caller-observable
projection of this parser: framing validation, per-field wire
type enforcement, field 3's stored `u32`, field 6's payload,
and the nested id-1 string (measured as a C string). The full
evidence trail is in `~/workspace/snaptube-re/rea-audit/nms-w3.md`.

**What would be needed for the remaining residue:** a lifter for
the VM bytecode at ELF `0x10410` (opcode 224) and for the
flattened region at `0x2917C` (301), or dynamic instrumentation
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
| Native `meta()` bodies per opcode | **Partially ported** — the flattened body at ELF `0x3A28C` was recovered in the follow-up audit (see "Recovered per-opcode bodies" above): the setter/getter family (101–171 range, 172, 303) is implemented in `recovered::RecoveredBackend`; workstream 3 added 154, 156, 162, 223, and 302 (the last two via the recovered protobuf-style parser in `proto`); the documented residue (155, 157, 158, 160, 200, 222, 227, 301, 601) stays `None`; opcode 224 is implemented in `feature224` behind injectable device inputs (above). The default (`UnavailableBackend`) still returns `None` for everything, exactly as Java behaves when the `.so` is missing/load-fails |
| Java collector switch (`ces.b.a`) internals | **Not ported** — Android-framework wrappers; tabulated in `codes::java_dispatch` only |

Pure Rust, `#![forbid(unsafe_code)]`, zero dependencies.

## Layout

```
Cargo.toml
src/lib.rs       identity constants, MetaValue, NativeBackend, njss
src/codes.rs     meta() opcode tables (native + Java dispatch)
src/config.rs    PglSsConfig / Builder + DEX-exact constants
src/manager.rs   PglSsManager model + get_boot_id
src/proto.rs     the recovered protobuf-style parser (opcodes 223/302)
src/feature224.rs opcode 224: wyhash variant + AES-256-CBC feature hash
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

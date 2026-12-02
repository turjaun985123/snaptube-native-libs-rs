# crashlytics-rs

A pure-Rust, zero-dependency port of the four **Firebase Crashlytics
NDK** native libraries shipped in the SnapTube APK (arm64-v8a),
reverse-engineered statically (ELF census, `strings`, Capstone spot
disassembly, dex metadata parsing — nothing was executed).

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the user's standing rule for this project, no local builds or
> tests were run. The test suite in `tests/` was written with the
> crate and is executed by GitHub Actions (`.github/workflows/ci.yml`
> runs format check, clippy and tests). No test result is claimed
> here.

> **The headline finding:** the native side of Crashlytics is not a
> JSON/protobuf session reporter at all — it is Google **Crashpad**.
> Native crashes become **minidumps** (`<uuid>.dmp`) in a Crashpad
> report database. The familiar Crashlytics JSON report model
> (`com.google.firebase.crashlytics.internal.model.CrashlyticsReport`,
> present in `classes3.dex`) is built on the **Java side only** and
> does not appear in these four libraries. Breadcrumbs, custom keys
> and logs likewise live on the Java side; the native client library
> merely *forwards* them through JNI (see §3).

All four libraries were built with Android clang 14.0.6 / LLD 14.0.6,
NDK r25b (25.1.8937393), from the `firebase-android-sdk` tree
(`firebase-crashlytics-ndk`, path evidence in §4). Version string in
`libcrashlytics.so`: **`3.2.0`** (`"Initializing libcrashlytics version %s"`).

---

## 1. ELF census

| file | bytes | type | SONAME | NEEDED | stripped |
|---|---:|---|---|---|---|
| `libcrashlytics.so` | 195,568 | ELF64 AArch64 `DYN` | `libcrashlytics.so` | liblog, libc, libm, libdl | yes |
| `libcrashlytics-common.so` | 755,864 | ELF64 AArch64 `DYN` | `libcrashlytics-common.so` | liblog, **libz**, libdl, libc, libm | yes |
| `libcrashlytics-handler.so` | 185,960 | ELF64 AArch64 `DYN` | `libcrashlytics-handler.so` | liblog, libz, libc, libm, libdl | yes |
| `libcrashlytics-trampoline.so` | 9,584 | ELF64 AArch64 **`DYN` (PIE executable)**, entry `0x674`, interp `/system/bin/linker64` | — (no SONAME) | liblog, libc, libm, libdl | **no** (`.symtab` + DWARF retained) |

Build IDs: core `988a3ef4…`, common `84458063…`, handler `6b90d7ed…`,
trampoline `acf6365f…`. Only the common library carries a
`.note.crashpad.info` section (Crashpad's module-info note; its
8-byte payload is the vaddr `0xbb238`, i.e. the note points at the
module's Crashpad info struct). `libz` in common/handler is for
Crashpad's gzip upload bodies and zlib streams (`deflate`/`inflate`
imports); the core and trampoline need no compression.

**Inter-library dependencies are NOT ELF `NEEDED` edges.** No library
lists another Crashlytics library as `NEEDED`. All cross-library
calls go through explicit `dlopen`/`dlsym` at runtime:

```
                        dlopen(sibling path) + dlsym("CrashpadHandlerMain")
  libcrashlytics.so ──────────────────────────────────────────────┐
  (in-process client)                                             │
                                                                  ▼
  libcrashlytics-handler.so ── dlopen(path from Java) ──► libcrashlytics-common.so
  (CrashpadMain JNI shim)        + dlsym("CrashpadHandlerMain")   (Crashpad itself)
                                                                  ▲
  libcrashlytics-trampoline.so ─ dlopen(argv[1]) ─────────────────┘
  (standalone executable)        + dlsym("CrashpadHandlerMain")
```

The sibling path is found by the core library via `dladdr` on itself
plus the `.rodata` strings `"/libcrashlytics.so"`, `"!/lib"`,
`"!/lib/"`, `"arm64-v8a"`, `"ro.arch"` — i.e. it reconstructs the
APK's native-library directory and swaps its own file name for
`libcrashlytics-common.so`.

## 2. Exports (complete `.dynsym` defined-symbol lists)

### `libcrashlytics.so` — 8 defined symbols

| address | size (B) | symbol |
|---:|---:|---|
| `0x100d0` | 32 | `JNI_OnLoad` |
| `0x100f0` | 276 | `JNI_Init` |
| `0x10278` | 420 | `external_api_initialize` |
| `0x10488` | 12 | `external_api_dispose` |
| `0x1065c` | 156 | `external_api_set` |
| `0x106f8` | 144 | `external_api_log` |
| `0x10788` | 148 | `external_api_set_user_id` |
| `0x11544` | 116 | `CrashpadHandlerMain` (lazy forwarder into common) |

### `libcrashlytics-common.so` — 3 defined symbols

| address | size (B) | symbol |
|---:|---:|---|
| `0x36b50` | 344 | `CrashpadHandlerMain` |
| `0x36dbc` | 240 | `install_signal_handler_linker` |
| `0x36eac` | 268 | `install_signal_handler_java` |

### `libcrashlytics-handler.so` — 2 defined symbols

| address | size (B) | symbol |
|---:|---:|---|
| `0xf998` | 36 | `JNI_OnLoad` |
| `0xf9bc` | 356 | `JNI_Init` |

### `libcrashlytics-trampoline.so` — no exports

Only undefined imports (`__libc_init`, `__cxa_atexit`, `dlopen`,
`dlsym`, `dlerror`, `__android_log_print`). Its local symbols (from
the retained `.symtab`) name `_start @ 0x674` and
`main @ 0x6fc` (192 B, hidden visibility), source file
`handler_trampoline.cpp`, log tag in `main`'s local `kTag`:
`"libcrashlytics-trampoline"`.

Everything else in the three stripped libraries is statically linked
libc++/libunwind plus, in common, the whole of Crashpad (client,
handler, snapshot, minidump, util) and mini_chromium base.

## 3. Per-library role verdicts

### 3.1 `libcrashlytics-trampoline.so` — entry/forwarder (executable)

From the (unstripped) disassembly of `main`:

1. `argc < 2` → `__android_log_print(ANDROID_LOG_FATAL=7, "libcrashlytics-trampoline", "usage: %s <path>", argv[0])`, return 1.
2. `handle = dlopen(argv[1], 0x101)` — `0x101 = RTLD_GLOBAL | RTLD_NOW`; on failure log `("dlopen: %s", dlerror())`, return 1.
3. `fn = dlsym(handle, "CrashpadHandlerMain")`; on failure log `("(%s) dlsym: %s", argv[1], dlerror())`, return 1.
4. Tail-call `fn(argc - 1, argv + 1)` — the library path becomes the
   handler's `argv[0]`.

Crashpad needs the handler to run as its own process; Android cannot
exec a `.so`, so this tiny PIE is the exec'able shell and the real
handler code stays in the common library.

### 3.2 `libcrashlytics-handler.so` — handler-process JNI shim

The Java entry is `com.google.firebase.crashlytics.ndk.CrashpadMain`
(dex, `classes3.dex`): methods `main(String[])` and
`crashpadMain(String[])`, both `([Ljava/lang/String;)V`. Android
starts this class via `app_process` in a separate process when a
crash must be handled out of process.

`JNI_OnLoad` returns `JNI_VERSION_1_6` on success, `-1` on failure
(same idiom as the core lib). `JNI_Init` (the `RegisterNatives` body
for `crashpadMain`):

* converts the `String[]` to C `argv` (`GetArrayLength`,
  `GetObjectArrayElement`, `GetStringUTFChars` per element);
  element index 1 is consumed specially while building the vector
  (**inference:** it is the path of `libcrashlytics-common.so`,
  matching the error string `"Could not load libcrashlytics-common.so from %s"`);
* resolves `CrashpadHandlerMain` from the common library and calls
  it with **`argc - 1`** and the remaining `argv` — element 1 (the
  common-library path) is extracted from the vector first, so it is
  not passed on (mirroring the trampoline's `argc - 1, argv + 1`
  convention; REA audit NEW-1);
* on resolution failure logs `"Unable to load necessary components to capture crash"`
  under tag `"libcrashlytics"` and returns 0.

### 3.3 `libcrashlytics-common.so` — Crashpad (report capture + database + upload)

This is upstream Google Crashpad, vendored under
`firebase-crashlytics-ndk/src/main/jni/crashpad/` with third-party
sources at `third_party/crashpad/{client,handler,snapshot,minidump,util}`
and `third_party/mini_chromium` (dozens of source-path strings; see
the crate docs). Its three exports:

* `CrashpadHandlerMain(argc, argv)` — Crashpad's `HandlerMain`
  (`handler/handler_main.cc`). Parses the command line (§5), opens
  the report database, and runs the exception-handler server
  (`handler/linux/exception_handler_server.cc`): it waits on a
  socket for client crash notifications, `ptrace`-attaches to the
  crashing process (imports: `ptrace`, `process_vm`-style `/proc/%d/mem`
  reads, `tgkill`), snapshots threads/registers/memory/modules
  (`snapshot/linux/*`), writes a minidump (`minidump/*_writer.cc`),
  and an upload thread (`handler/crash_report_upload_thread.cc`)
  posts finished reports as gzip'd `multipart/form-data`
  (`util/net/http_multipart_builder.cc`, form field name
  `"upload_file_minidump"`) when uploads are enabled.
* `install_signal_handler_linker` / `install_signal_handler_java` —
  the two client-side entry points the core library looks up by name
  (both names are `.rodata` strings in `libcrashlytics.so`). They
  install Crashpad's signal handling in the client process — one for
  the linker-namespace registration path, one for the Java/ART path
  (names are direct evidence; the linker/java split of duties is
  **inference** from the names). Signal plumbing imports in common:
  `sigaction`, `sigaltstack`, `sigemptyset`, `raise`; Crashpad's
  `util/posix/signals.cc` is among the source paths. **The exact
  signal list was not enumerated** from this stripped build and is
  not guessed here.

`CrashpadHandlerMain` in common starts by splitting its first
argument on `'='` (disassembly: a `std::string::find('=')` early in
the function) — consistent with `HandlerMain` receiving the
handler's option vector.

### 3.4 `libcrashlytics.so` — in-process JNI client API

Java side (dex): `com.google.firebase.crashlytics.ndk.JniNativeApi`

| method | signature |
|---|---|
| `<init>` | `(Landroid/content/Context;)V` |
| `nativeInit` | `([Ljava/lang/String;Ljava/lang/Object;)Z` |
| `a` | `(Ljava/lang/String;Landroid/content/res/AssetManager;)Z` |
| `b` | `(Ljava/io/File;Ljava/lang/String;)Z` |
| `c` | `(Ljava/util/List;Landroid/content/pm/PackageInfo;)V` |
| `d` | `()I` |
| `e` | `(Landroid/content/pm/PackageInfo;)Ljava/lang/String;` |
| `f` | `()Z` |
| `g` | `(Ljava/io/File;Ljava/lang/String;)Z` |
| `h` | `(Ljava/lang/String;)[Ljava/lang/String;` |

(`a`–`h` are R8-obfuscated; their bodies are Java helpers around
`nativeInit` — only `nativeInit` is a native method, matching the
single `JNI_Init` registration in the binary. The registrar is
`com.google.firebase.crashlytics.ndk.CrashlyticsNdkRegistrar`;
load failure is reported in Java as *"libcrashlytics could not be
loaded. This APK may not have been compiled for this device's
architecture. NDK crashes will not be reported."*)

Native behaviour, from disassembly:

* `JNI_OnLoad @ 0x100d0` — returns `0x00010006` (`JNI_VERSION_1_6`)
  when internal init's low bit is set, else `-1`.
* `JNI_Init @ 0x100f0` — the `nativeInit` body. Reads array elements
  **2, 0, 1** (in that order) via `GetObjectArrayElement` +
  `GetStringUTFChars`, passes the three strings to the internal
  initializer at `0x11510`, then logs
  `"Initializing native crash handling %s."` (`"successful"` /
  `"failed"`) under tag `"libcrashlytics"` and returns the boolean.
  *Which* path each string carries was not recovered — the port
  treats them as opaque init args.
* `external_api_initialize @ 0x10278` — reflective bridge used by the
  Java NDK layer: `FindClass("com/google/firebase/crashlytics/FirebaseCrashlytics")`,
  resolves static `getInstance()Lcom/google/firebase/crashlytics/FirebaseCrashlytics;`,
  calls it, then `GetMethodID` for **`log`** (`(Ljava/lang/String;)V`),
  **`setCustomKey`** and **`setUserId`** (`(Ljava/lang/String;Ljava/lang/String;)V`),
  allocates a 32-byte context `{instance, log_mid, setCustomKey_mid, setUserId_mid}`
  and returns it (null on any failure).
* `external_api_set @ 0x1065c` / `external_api_log @ 0x106f8` /
  `external_api_set_user_id @ 0x10788` — each null-checks the context
  and **every** field, then invokes the cached method through a
  common call helper (discriminator `2` for set, `1` for log and
  set-user-id). Silent no-ops when uninitialized. This is the entire
  native footprint of custom keys / logs / user id: **storage is
  Java-side** (the public Java API is `FirebaseCrashlytics.log`,
  `.setCustomKey(s)`, `.setUserId`, `.recordException`,
  `.sendUnsentReports`, `.deleteUnsentReports`,
  `.didCrashOnPreviousExecution`, `.checkForUnsentReports` — dex
  string evidence).
* `external_api_dispose @ 0x10488` — null check, then free.
* `CrashpadHandlerMain @ 0x11544` — lazy forwarder: resolve the real
  symbol in the sibling `libcrashlytics-common.so` (errors:
  `"Could not load libcrashlytics-common.so"`,
  `"Could not find %s in libcrashlytics-common.so"`,
  `"Could not find self when loading libcrashlytics-common.so"`),
  tail-call it, `-1` on failure.

Also in `.rodata`: `"Initializing libcrashlytics version %s"` with
`"3.2.0"`, `"ro.build.version.sdk"`, `"exynos9810"` (a Crashpad
snapshot quirk), and the libc++abi/libunwind runtime the handlers
share with common.

## 4. Report format findings

### 4.1 What a native crash produces (direct evidence)

* A **minidump file** named **`<uuid>.dmp`** in a Crashpad report
  database, written by Crashpad's minidump writers
  (`minidump_file_writer.cc`, `minidump_system_info_writer.cc`,
  `minidump_exception_writer.cc`, `minidump_thread_writer.cc`,
  `minidump_module_writer.cc`, `minidump_memory_writer.cc`,
  `minidump_annotation_writer.cc`,
  `minidump_simple_string_dictionary_writer.cc`, …).
* The dump can alternatively be streamed to the log between
  `"-----BEGIN CRASHPAD MINIDUMP-----"` /
  `"-----END CRASHPAD MINIDUMP-----"` (with an
  `"-----ABORT CRASHPAD MINIDUMP-----"` marker on failure) under
  `--write-minidump-to-log`.
* Readers validate dumps: `"minidump signature mismatch"`,
  `"minidump version mismatch"`, plus per-stream size-mismatch
  checks (`"system info size mismatch"`, `"thread_list size mismatch"`,
  `"annotation list size mismatch"`, …). This port implements the
  standard minidump container (32-byte header, `"MDMP"` signature,
  stream directory) and mirrors the signature/version rejections;
  the header version constant 42899 is the standard minidump
  version and is marked **inference** (the check is evidenced, the
  number was not extracted). Per-stream payload structs were **not**
  recovered field-by-field and are treated as opaque bytes.
* Report UUID text form: `"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x"`
  (direct evidence), parse failures logged as
  `"Couldn't interpret report uuid"`. UUIDs are random
  (`/dev/urandom` strings in common).
* Minidump annotations include the simple string dictionary and the
  keys `"Crashpad.ExceptionCode.Android"` /
  `"Crashpad.HandlerCrash.ExceptionCode.Android"` (direct evidence).

### 4.2 The Crashpad database layout (direct evidence)

```
<database>/                     (handler flag --database=PATH, required)
    settings.dat                (validated: "Settings magic is not ", "Settings version is not ")
    pending/                    ("PruneCrashReportDatabase: Failed to get pending reports")
        <uuid>.dmp
        <uuid>.meta
    completed/                  ("PruneCrashReportDatabase: Failed to get completed reports")
        <uuid>.dmp
        <uuid>.meta
    attachments/                (per-report attachment files)
    .lock / .__lock__           (database lock files)
```

Lifecycle strings: `"PrepareNewCrashReport failed"`,
`"FinishedWritingCrashReport failed"`,
`"Database Pruning: Failed to remove report "`. Uploads are gated
by the database settings (`--url` help: *"send crash reports to this
Breakpad server URL, only if uploads are enabled for the database"*)
and posted as multipart form data with the dump in the
`upload_file_minidump` field, gzip-compressed unless
`--no-upload-gzip`.

**Not recovered (marked, not fabricated):** the binary layout of
`settings.dat` beyond its magic/version validation, and the
`<uuid>.meta` serialization (upstream Crashpad uses a protobuf for
report metadata; no field-level evidence was extracted from this
stripped build). The port keeps the evidenced names/layout and uses
its own documented text encodings for both files — see `src/db.rs`.

### 4.3 What is *not* in the native libraries

* No JSON anywhere: no JSON writer/parser strings in any of the
  four libraries. (The Java side encodes `CrashlyticsReport` to JSON
  with firebase-encoders — dex-only.)
* No protobuf runtime strings in the core/handler/trampoline; in
  common, no protobuf field evidence was recovered (see above).
* No breadcrumb storage natively: breadcrumbs/logs/keys/user-id are
  forwarded to Java ( §3.4). Any breadcrumb *cap* is a Java-side /
  port decision, not a native constant.

## 5. Handler command line (from common's embedded `--help`)

`"Crashpad's exception handler server."` — options:
`--annotation=KEY=VALUE`, `--attachment=FILE_PATH`, `--database=PATH`
(required), `--initial-client-fd=FD`, `--metrics-dir=DIR`,
`--monitor-self`, `--monitor-self-annotation=KEY=VALUE`,
`--monitor-self-argument=ARG`, `--no-identify-client-via-url`,
`--no-periodic-tasks`, `--no-rate-limit`, `--no-upload-gzip`,
`--no-write-minidump-to-database`,
`--sanitization-information=ADDRESS`, `--shared-client-connection`,
`--trace-parent-with-exception=ADDRESS`, `--url=URL`,
`--write-minidump-to-log`, `--help`, `--version`.
The port's `HandlerArgs::parse` implements this surface.

## 6. Port scope

One crate, `crashlytics-rs` (lib name `crashlytics`) — the four
libraries are one pipeline (trampoline → handler/common, client →
common), so a single crate with four modules mirrors the set better
than four inter-dependent crates:

| module | contents |
|---|---|
| `uuid` | report UUID, evidenced text format, parse/format |
| `minidump` | minidump container writer/reader (header + directory + opaque streams), signature/version checks |
| `db` | `CrashpadDb`: `settings.dat`, `pending/`/`completed/`, `<uuid>.dmp`/`.meta`, `attachments/`, prepare → write → finish → complete → prune lifecycle |
| `session` | `SessionContext`: breadcrumb ring buffer, log ring, custom keys, user id, Crashpad-style annotation flattening |
| `api` | `NativeApi` facade mirroring `external_api_*` + `nativeInit`; `trampoline_plan` mirroring trampoline `main`; `HandlerArgs` parser for the handler CLI |
| `capture` | `CrashRecorder`: std-only panic-hook crash recorder — on a Rust panic, writes the report/session model plus a minidump-style artifact into the `db` layout (see §7 for what is recovered vs. adapted) |
| `handler` | `crashpad_handler_main`: the handler CLI behaviour incl. both `argc − 1` calling conventions (trampoline shift, JNI-shim extraction); also exposed as the `crashpad_handler` binary target (`src/bin/crashpad_handler.rs`) |

Pure Rust, `#![forbid(unsafe_code)]`, **zero dependencies**
(std only, including `std::fs` for the database layout).

### Limits (explicit)

* **No native crash capture.** Signal handling, `sigaltstack`
  handlers, the `ptrace` broker and the exception-handler server
  cannot be implemented in safe Rust and are not faked — see §7.
  What this crate produces instead is a *Rust-panic* artifact via
  the safe panic hook in `capture`; it cannot produce a report from
  a native crash (SIGSEGV, SIGABRT, …).
* `settings.dat` / `.meta` encodings are the port's own text formats
  (native byte formats unrecovered — §4.2).
* Minidump stream payloads are opaque (container recovered, payload
  structs not — §4.1).
* `nativeInit`'s three string arguments are opaque (order recovered,
  meanings not — §3.4).
* Breadcrumb/log capacities (100 each) are port choices.

## 7. Platform boundary — signal / ptrace capture

This section is the precise boundary between the original pipeline
and this crate. Nothing on the "original" side of the table is
implemented here, and nothing on the "this crate" side should be
mistaken for it.

### What the original does

* **In-process signal handling (client side).**
  `libcrashlytics-common.so` exports `install_signal_handler_linker`
  and `install_signal_handler_java`; Crashpad's client installs
  handlers for fatal signals with `sigaction` on an alternate
  signal stack (`sigaltstack`), using `sigemptyset` & friends
  (imports and `util/posix/signals.cc` are direct evidence; the
  exact signal list was not enumerated from this stripped build).
  When a fatal signal arrives, the handler runs *in the crashing
  process*, on the alternate stack, under async-signal-safety
  constraints.
* **Out-of-process handling (handler side).**
  `CrashpadHandlerMain` in common runs Crashpad's
  exception-handler server (`handler/linux/exception_handler_server.cc`):
  it waits on a socket for a client crash notification,
  `ptrace`-attaches to the crashing process, reads its memory via
  `/proc/<pid>/mem`-style access, snapshots threads / registers /
  memory / modules (`snapshot/linux/*`), writes the minidump from
  that snapshot (`minidump/*_writer.cc`), and can signal the
  crashing process (`tgkill` import). The handler runs as its own
  process — reached through the trampoline PIE or the
  `app_process` JNI shim (§3.1–3.2) — precisely so it survives the
  client it inspects.
* **Result:** a minidump whose streams are binary snapshots of a
  real native crash: register contexts, thread stacks, memory
  regions, loaded modules, the faulting signal/exception code
  (annotations `Crashpad.ExceptionCode.Android`, …).

### What this crate does instead

* **A panic hook, and only a panic hook** (`src/capture.rs`).
  `CrashRecorder::install_panic_hook` registers a
  `std::panic::set_hook` closure. When a *Rust panic* unwinds (in
  any thread), the hook builds a `PanicRecord` from the panic
  payload, `Location` and current thread name, snapshots the
  crate's `SessionContext` (breadcrumbs, logs, custom keys, user
  id), and writes a crash artifact through the recovered database
  lifecycle (`prepare_report` → `write_dump` → `finish_report`,
  `pending/<uuid>.dmp` + `pending/<uuid>.meta`, annotations
  `crash.kind=rust_panic`, `capture.mechanism=panic_hook`,
  `panic.message`, `panic.thread`, `panic.location`). It then
  chains to the previously installed hook, so normal panic
  reporting still happens. All errors inside the hook are ignored:
  a hook must never panic.
* **A minidump-*style* artifact.** The `.dmp` is the recovered
  container (§4.1: `MDMP` header + stream directory, written by
  `minidump::Minidump`), but its payloads are the port's own text
  encodings: the exception stream carries `kind` / `message` /
  `thread` / `location` fields, and breadcrumbs/session data ride
  in two port-private stream types (`capture::panic_stream_type`,
  deliberately outside the standard numbering). There are no
  registers, no fault address, no signal number and no stack
  memory in it, because a Rust panic has none of those to record —
  and none are fabricated.
* **The handler CLI, without the server** (`src/handler.rs`,
  binary target `crashpad_handler`). Argument parsing, `--help`,
  `--version`, the required-`--database` check and both recovered
  `argc − 1` conventions are implemented exactly:
  the trampoline's `CrashpadHandlerMain(argc − 1, argv + 1)` shift
  (library path becomes the handler's `argv[0]`) and the JNI shim's
  variant (element 1, the common-library path, is extracted and
  *not* forwarded; the handler still receives `argc − 1`
  arguments). A successfully parsed invocation opens the database
  and reports its state — then stops. The server loop is the
  boundary, not a stub pretending to serve.

### Why

Every mechanism on the original side is impossible in this crate's
terms, by construction:

* Installing a signal handler, running code on an alternate signal
  stack, and doing anything async-signal-safe requires `unsafe`
  (raw `sigaction`, raw pointers, FFI to libc). The same holds for
  `ptrace`, reading another process's memory, and the client-socket
  protocol between a dying process and its handler.
* This crate is `#![forbid(unsafe_code)]` with zero dependencies —
  not merely a policy of avoiding `unsafe`, but a compiler-enforced
  ban with no FFI surface at all. There is no safe-Rust API for any
  of the above, in std or (under the zero-dependency rule) anywhere
  else.
* A panic hook is the strongest crash-adjacent hook std *does*
  offer in safe Rust: it observes every Rust panic process-wide,
  with the message, location and thread, while the process is still
  coherent enough to take a mutex, format strings and write files
  — none of which a signal handler in a crashed process may safely
  do. It is therefore the honest safe-Rust substitute: narrower
  (panics only, no native faults, no post-mortem snapshot) and
  labelled as such everywhere it appears.

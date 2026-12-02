# matrix-hook-rs

A pure-Rust, zero-dependency, **API-level** port of the two Tencent
Matrix hook libraries that ship **only in the `armeabi-v7a` folder** of
the SnapTube APK (verified: `lib/arm64-v8a/` contains neither):

| file | size | sha256 (first 16) | BuildID |
|---|---:|---|---|
| `libmatrix-hookcommon.so` | 173,912 B | `23256f0cbea10362…` | `5d667e3dd2c0f6d4d9ba620b00da65e9e010be38` |
| `libmatrix-pthreadhook.so` | 13,912 B | `8b2beb68f7c35f83…` | `2c37b95f3e4b0f9714b195f9ec3e7bef9e8d51c9` |

Both are ELF32 ARM EABI5 (soft-float), stripped, `BIND_NOW`, built
with the gold linker 1.12 (hookcommon: Android NDK r21b, build
6352462; pthreadhook: clang 9.0.8, Android build 6317467).

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the project's standing rule (no local builds/tests; CI only),
> this crate was written without compiling. Its test suite is shipped
> in `src/` unit tests and `tests/api.rs` and is executed by GitHub
> Actions. No test result is claimed here.

Reverse-engineered statically (readelf + Capstone ARM/Thumb
disassembly of the install/JNI paths + dex string census). Nothing was
executed and nothing was downloaded.

---

## 1. How the two libraries relate — proven, not assumed

`libmatrix-pthreadhook.so` is a **client** of
`libmatrix-hookcommon.so`:

* pthreadhook's `DT_NEEDED`, in order: `libmatrix-hookcommon.so`,
  `liblog.so`, `libm.so`, `libdl.so`, `libc.so`.
* 12 of pthreadhook's 46 undefined symbols resolve to hookcommon
  exports: `internal_hook_logger`, `enable_hook_logger`,
  `matrix::PauseLoadSo`, `matrix::ResumeLoadSo`,
  `xhook_block_refresh`, `xhook_unblock_refresh`, `xhook_enable_debug`,
  `xhook_enable_sigsegv_protection`, `xhook_refresh`,
  `xhook_grouped_register`, `xhook_grouped_ignore`,
  `xhook_export_symtable_hook` — plus libc++ support
  (`std::__ndk1::mutex` lock/unlock/dtor, `operator new/delete`) from
  hookcommon's statically-linked, default-visibility libc++.
* hookcommon does **not** depend on pthreadhook.
* pthreadhook notably does **not** import the plain `xhook_register`,
  nor `pthread_create` itself — it resolves the pthread originals at
  runtime with `dlopen("libc.so", RTLD_LAZY)` + `dlsym`.

So the brief's hypothesis holds: **hookcommon = the shared PLT-hook
engine + common Matrix hook infrastructure; pthreadhook = a
pthread-specific client of it.**

---

## 2. `libmatrix-hookcommon.so` — the engine

Census: SONAME `libmatrix-hookcommon.so`; NEEDED `liblog`, `libm`,
`libdl`, `libc` only (libc++/libc++abi and the whole hook engine are
statically linked). `.dynsym` has **752 entries: 650 defined, 102
undefined**. The overwhelming bulk of the defined symbols are the
statically linked libc++ (`std::__ndk1::*`, `__cxxabiv1` RTTI/vtables,
`__cxa_*`) exported with default visibility. The meaningful,
non-libc++ exports:

### 2.1 xHook public API (iQIYI xHook; `.rodata`: `"1.1.12"`, `"libxhook 1.1.12 (arm)"`)

The `xhook_*` functions at `0x136c1..=0x136f1` are 4-byte Thumb
`B.W` veneers into ARM-mode bodies at the end of `.text`, forwarding
to the `xh_core_*` implementations:

| export | addr | size | core implementation |
|---|---:|---:|---|
| `xhook_register` | `0x136c1` | 4 | `xh_core_register` @ `0x10f6d` (32) |
| `xhook_refresh` | `0x136c9` | 4 | `xh_core_refresh` @ `0x11385` (372) |
| `xhook_clear` | `0x136cd` | 4 | `xh_core_clear` @ `0x114f9` (260) |
| `xhook_enable_debug` | `0x136d1` | 4 | `xh_core_enable_debug` @ `0x1191d` (24) |
| `xhook_enable_sigsegv_protection` | `0x136d5` | 4 | `xh_core_enable_sigsegv_protection` @ `0x11935` (20) |
| `xhook_block_refresh` | `0x136d9` | 4 | `xh_core_block_refresh` @ `0x10f0d` (44) |
| `xhook_unblock_refresh` | `0x136dd` | 4 | `xh_core_unblock_refresh` @ `0x10f39` (52) |
| `xhook_grouped_register` | `0x136e1` | 4 | `xh_core_grouped_register` @ `0x110f5` (112) |
| `xhook_grouped_ignore` | `0x136e5` | 4 | `xh_core_grouped_ignore` @ `0x11319` (106) |
| `xhook_elf_open` | `0x136e9` | 4 | `xh_core_elf_open` @ `0x11949` (328) |
| `xhook_got_hook_symbol` | `0x136ed` | 4 | `xh_core_got_hook_symbol` @ `0x11b75` (164) |
| `xhook_elf_close` | `0x136f1` | 4 | `xh_core_elf_close` @ `0x11c65` (26) |
| `xhook_export_symtable_hook` | `0x136f5` | **484** | real body (xhook_ext; log tag `xhook_ext`, `hooking %s in %s using export table hook.`) |

Also exported: `xh_core_ignore` @ `0x1103d` (20).

Engine internals behind them: `xh_elf_init` @ `0x125f9` (1208),
`xh_elf_hook` @ `0x12ab1` (960 — the GOT-writing routine; logs
`hooking %s in %s`, `XH_HK_OK %p: %p -> %p %s %s`),
`xh_elf_find_symidx_by_name` @ `0x12419` (480),
`xh_elf_check_elfheader` @ `0x123d9` (64);
maps walking over `/proc/self/maps` (tag `Matrix.Maps`):
`xh_maps_update` @ `0x13321` (556), `xh_maps_query` @ `0x1354d` (164),
`xh_maps_iterate` @ `0x135f1` (96), `xh_maps_invalidate` @ `0x13309`
(24); memory-protection helpers `xh_util_get_mem_protect` @ `0x13145`
(108), `xh_util_write_memory_safely` @ `0x13291` (88),
`xh_util_set_addr_protect` @ `0x13243` (54),
`xh_util_flush_instruction_cache` @ `0x13279` (24),
`xh_util_get_addr_protect` @ `0x13239` (10);
version: `xh_version` @ `0x132e9`, `xh_version_str` @ `0x132f1`,
`xh_version_str_full` @ `0x132fd`; globals `xh_log_priority` @
`0x2b048`, `enable_log` @ `0x2b290`.

The xHook upstream JNI surface is also present:
`Java_com_qiyi_xhook_NativeHandler_refresh` @ `0x1311b`,
`_enableDebug` @ `0x1312b`, `_clear` @ `0x13127`,
`_enableSigSegvProtection` @ `0x13137`.

### 2.2 Matrix layer (C++, `matrix::` namespace)

| export (demangled) | addr | size | role |
|---|---:|---:|---|
| `matrix::InstallSoLoadMonitor()` | `0xf5d1` | 1136 | hooks the linker's `dlopen`/`android_dlopen_ext`/`dlclose` (found via internal names `__dl___loader_dlopen`, `__dl__Z8__dlopenPKciPKv`, `__loader_dlopen`, and the analogous `android_dlopen_ext`/`dlclose` triples); logs under `Matrix.SoLoadMonitor`; refuses N/N_MR1 (`Does not support N and N_MR1 so far.`) |
| `matrix::AddOnSoLoadCallback(void (*)(const char *))` | `0xfaed` | 56 | register a per-load callback |
| `matrix::PauseLoadSo()` | `0xfb5d` | 64 | pause load reporting |
| `matrix::ResumeLoadSo()` | `0xfbb1` | 48 | resume load reporting |
| `matrix::IterateMaps(std::function<bool(unsigned, unsigned, char *, const char *, void *)> const &, void *)` | `0xf44d` | 316 | `/proc/self/maps` iteration for other Matrix components |

### 2.3 JNI layer — `com.tencent.matrix.hook.HookManager`

| export | addr | size |
|---|---:|---:|
| `JNI_OnLoad` | `0xf061` | 48 |
| `Java_com_tencent_matrix_hook_HookManager_doPreHookInitializeNative` | `0xf091` | 300 |
| `Java_com_tencent_matrix_hook_HookManager_doFinalInitializeNative` | `0xf1bd` | 128 |
| `get_java_stacktrace` | `0xf23d` | 244 |

Disassembly of the two initializers (log tag `Matrix.JNICommon`):

* **doPreHookInitializeNative** — once-only (guard byte; second call
  logs `doPreHookInitializeNative was already called.` and returns
  the previous result). Finds class
  `com/tencent/matrix/hook/HookManager`, creates a global ref
  (→ global `m_class_HookManager` @ `0x2b0c0`), resolves the static
  method `getStack` `()Ljava/lang/String;` (→ `m_method_getStack` @
  `0x2b0c4`), then calls `matrix::InstallSoLoadMonitor()` and
  `rp_init()`. Returns `jboolean`.
* **doFinalInitializeNative** — once-only (second guard byte;
  `doFinalInitializeNative was already called.`). Calls
  `xhook_enable_debug(arg)`,
  `xhook_enable_sigsegv_protection(!arg)` (negation computed via a
  `clz`/`lsr` sequence), then `xhook_refresh(0)`; a non-zero refresh
  result is logged as `Fail to call xhook_refresh, ret: %d`.
* `get_java_stacktrace` calls back into the cached Java
  `HookManager.getStack()` (logs `get_java_stacktrace call/called`,
  tag `Matrix.HookCommon`).

Logging: `enable_hook_logger` @ `0xf3fd` (12),
`internal_hook_logger` @ `0xf409` (40),
`internal_hook_vlogger` @ `0xf431` (28), `flogger0` @ `0xf3d9` (34).
There is also a diagnostic log path under
`/sdcard/Android/data/com.tencent.mm/MicroMsg/Diagnostic/log` — a
WeChat leftover in the upstream Matrix code.

### 2.4 Supporting machinery (all exported)

* **Reentrancy prevention** (`rp_*`, tag `ReentrantPrevention`,
  string `calling rp_release() before rp_acquire`):
  `rp_init()` @ `0xf351`, `rp_acquire()` @ `0xf36d`,
  `rp_release()` @ `0xf3a5`.
* **semi-dlfcn** — a private `dlopen` re-implementation that opens SOs
  by path suffix via `/proc/self/maps` + `dl_iterate_phdr` (tag
  `semi_dlfcn`; log globals `g_semi_dlfcn_log_enabled` @ `0x2b118`,
  `g_semi_dlfcn_log_level` @ `0x2b030`):
  `semi_dlopen` @ `0x105bd` (476), `semi_dlsym` @ `0x10c2d` (260),
  `semi_dlclose` @ `0x10d31` (168), `semi_dl_iterate_phdr` @ `0x10035`
  (636).
* **fastunwind** — `fastunwind::Unwind(void **, unsigned)` @ `0xff59`
  (216) and `fastunwind::Unwind(void *, void **, unsigned)` @
  `0x10031` (4, veneer): a frame-pointer stack unwinder (the
  backtrace helper; hookcommon's own imports include
  `pthread_attr_getstack` / `pthread_getattr_np` for stack bounds).

Hookcommon's imports (102) are otherwise libc/liblog/libdl basics
plus the pthread and regex APIs its own machinery uses
(`pthread_create` among them — for its internal worker/refresh
thread, per the `xh_refresh_loop` string; it is a *consumer* of
pthread, not a pthread hooker).

---

## 3. `libmatrix-pthreadhook.so` — the pthread client

Census: SONAME `libmatrix-pthreadhook.so`; NEEDED as in §1;
`.dynsym` has **50 entries: exactly 4 defined, 46 undefined**. No
`JNI_OnLoad`. All four exports are JNI entries of
`com.tencent.matrix.hook.pthread.PthreadHook`:

| export | addr | size | recovered behaviour |
|---|---:|---:|---|
| `…_setThreadStackShrinkEnabledNative` | `0x15d1` | 12 | normalizes the `jboolean` and tail-calls the internal setter @ `0x1434`, which logs `[*] Calling SetThreadStackShrinkEnabled, enabled: %d` (tag `Matrix.PthreadHook`) and stores the byte in the globals block @ `0x4014` |
| `…_setThreadStackShrinkIgnoredCreatorSoPatternsNative` | `0x15dd` | 248 | converts the Java `String[]` (logs: `nullptr was past as patterns, clear previous set patterns.`, `Zero-length array was past as patterns, clear previous set patterns.`, `Fail to allocate buffer to transfer java pattern string.`), then the internal setter @ `0x1460` logs the array pointer/count and hands the patterns to the store @ `0xf5c`, which compiles each with `regcomp` (`Bad pattern: %s, compile error code: %d`, tag `Matrix.ThreadStackShinker`) |
| `…_enableLoggerNative` | `0x16d5` | 12 | normalizes the `jboolean` and forwards it to hookcommon's `enable_hook_logger` |
| `…_installHooksNative` | `0x16e1` | 312 | see below |

### 3.1 `installHooksNative(jboolean)` — disassembled

1. Loads `xhook_grouped_ignore` from its GOT slot and calls it once
   per default creator-SO ignore pattern —
   `xhook_grouped_ignore(4, pattern, NULL)` — for the 20 patterns in
   `.rodata` (`.*libwechatbacktrace\.so$`, `.*libtrace-canary\.so$`,
   `.*libwechatcrash\.so$`, `.*libmemguard\.so$`, `.*libmemmisc\.so$`,
   `.*liblog\.so$`, `.*libc\.so$`, `.*libm\.so$`, `.*libc\+\+\.so$`,
   `.*libc\+\+_shared\.so$`, `.*libstdc\+\+.so\.so$`
   (binary bytes verbatim: the dot before the first `so` in the
   libstdc++ pattern is **unescaped** — REA audit NEW-3),
   `.*libstlport_shared\.so$`, `.*/libwebviewchromium_loader\.so$`,
   `.*/libmatrix-hookcommon\.so$`, `.*/libmatrix-memoryhook\.so$`,
   `.*/libmatrix-pthreadhook\.so$`, `.*/libmatrix-opengl-leak\.so$`,
   `.*/libmatrix-memguard\.so$`,
   `.*/libTcpOptimizer\.mobiledata\.samsung\.so$`,
   `.*/libmatrix-traffic\.so$`).
2. Tail-calls the internal install routine @ `0x1490` with the
   boolean (which that routine passes to `xhook_enable_debug`).

Internal install @ `0x1490`:

1. Logs `[+] Calling InstallHooks, sThreadStackShinkEnabled: %d`
   [sic]. If the shrink flag byte is **0**: logs
   `[*] InstallHooks was ignored.` and returns — **nothing is
   hooked unless stack-shrinking is enabled**.
2. Lazily resolves and caches four originals from
   `dlopen("libc.so", 1 /* RTLD_LAZY */)` + `dlsym`, in this order:
   `pthread_create`, `pthread_setname_np`, `pthread_detach`,
   `pthread_join` (globals at `+4/+8/+0xc/+0x10` of `0x4014`).
   Only `pthread_create` is ever hooked; the other three are
   resolved originals the replacement machinery references
   (their names also appear as log labels `pthread_detach : %d` /
   `pthread_join : %d`).
3. `matrix::PauseLoadSo()`; `xhook_block_refresh()`.
4. `xhook_export_symtable_hook("libc.so", "pthread_create", repl,
   NULL)` and `xhook_grouped_register(4, ".*/.*\\.so$",
   "pthread_create", repl, NULL)`, where `repl` is the internal
   replacement at `0x1371`.
5. `xhook_enable_debug(arg)`, `xhook_enable_sigsegv_protection(0)`,
   `xhook_refresh(0)`, `xhook_unblock_refresh()`,
   `matrix::ResumeLoadSo()` (tail).

### 3.2 The replacement `pthread_create` (@ `0x1371`) and the shrink helper (@ `0x1018`)

The replacement takes its return address (`lr`) through
`dladdr()` to identify the creating SO (failure logs
`%d >> Fail to get caller info.` with `getpid()`). It copies the
caller's `pthread_attr_t` or initializes a fresh one
(`Fail to init new attr, ret: %d`), and — only if the caller was
identified **and** the shrink flag is on — calls the shrink helper
with (Dl_info, thread out-pointer, attr, start routine, arg). It
then calls the cached original `pthread_create` and destroys the
attr it created.

The shrink helper's decision chain (tag `Matrix.ThreadStackShinker`
[sic], strings in order; corrected per the REA/Ghidra re-audit of
2026-12-02, audit item A9):

0. attr is NULL → `attr is null, skip adjusting.` (NEW-1)
1. creator ends with the hardcoded suffix `/libhwui.so` →
   `Inside libhwui.so, skip adjusting.` (NEW-2 — a suffix check,
   **not** a regex pattern, evaluated before the pattern loop)
2. creator matches an ignored-creator pattern →
   `Thread in %s was ignored according to ignored creator so patterns.`
3. `pthread_attr_getstacksize` fails →
   `Fail to call pthread_attr_getstacksize, ret: %d`
4. size is neither the default native stack size nor the extra
   accepted constant `0x104000` (1,064,960) →
   `Stack size is not equal to default native stack size (%u != %u), give up adjusting.`
   (REFUTED-1: the gate is `size == default || size == 0x104000`.
   The default itself is lazily measured from a fresh attr, with
   hardcoded fallback `0xfc000` = 1,032,192 if that reads 0; the
   port models this with `resolve_default_stack_size()`.)
5. `size >> 14 == 0` (the binary's hardcoded too-small test, i.e.
   `size < 16384`; the value the log passes as `PTHREAD_STACK_MIN`
   is `0x2000` = **8192**, not bionic's 16384) →
   `Stack size is too small to reduce (%u / 2 < %u (PTHREAD_STACK_MIN)), give up adjusting.`
   (REFUTED-2: an earlier port formulation, `size/2 <
   PTHREAD_STACK_MIN` with `PTHREAD_STACK_MIN = 16384`, diverged
   for sizes 16384–32767, which the binary does shrink.)
6. else `pthread_attr_setstacksize(size >> 1)` →
   `Succesfully shrink thread stack size from %u to %u.` [sic];
   set failure → `Fail to call pthread_attr_setstacksize, ret: %d`;
   overall failure → `Fail to adjust stack size, ret: %d`.

Ordering nuance: the port's `shrink_decision()` checks
`UnknownCreator` before `Disabled`. In the binary those are not
ordered branches — the replacement invokes the helper only when
`dladdr` succeeded **and** the shrink flag is on, and the helper
itself never tests the flag — so the divergence is observable only
in the (unknown creator, disabled) corner of the pure function;
the native outcome (no adjustment) is identical.

**Hooked functions — final tally for this library: exactly one,
`pthread_create`.** Resolved-but-not-hooked originals:
`pthread_setname_np`, `pthread_detach`, `pthread_join`.

---

## 4. Java side — verdict

**Present.** The dex string pools (`classes.dex` and `classes5.dex`)
contain `Lcom/tencent/matrix/hook/HookManager;`,
`Lcom/tencent/matrix/hook/AbsHook;`,
`Lcom/tencent/matrix/hook/AbsHook$Status;`,
`Lcom/tencent/matrix/hook/HookManager$HookFailedException;`,
`Lcom/tencent/matrix/hook/pthread/PthreadHook;`, and
`Lcom/tencent/matrix/hook/pthread/PthreadHook$a;`, plus the native
method names `doPreHookInitializeNative`, `doFinalInitializeNative`,
`installHooksNative`, `setThreadStackShrinkEnabledNative`,
`setThreadStackShrinkIgnoredCreatorSoPatternsNative`,
`enableLoggerNative`, `getStack`, and the library names
`matrix-hookcommon` / `matrix-pthreadhook` (loaded via a
`loadLibrarySafety` path, per adjacent strings). The wider Matrix
framework (`com.tencent.matrix.lifecycle.*`, `trace`, `util`, …) is
also in the dexes. So both native libraries have their expected Java
counterparts in this APK; no JNI registration is dynamic
(`JNI_OnLoad` in hookcommon does not register the PthreadHook
natives — that library has no `JNI_OnLoad` at all, so its four
exports are bound by name).

---

## 5. The port

One crate, `matrix-hook-rs` (lib `matrix_hook`), pure Rust,
`#![forbid(unsafe_code)]`, **zero dependencies**:

| module | models |
|---|---|
| `hook` | `HookDescriptor` / `IgnoreRule` / `ExportTableHook` (group, pathname regex, symbol, `Replacement` **as data**: id + name + `CallbackSig`), `HookError`, group constants (`PTHREAD_HOOK_GROUP = 4` evidenced; `DEFAULT_GROUP = 0`) |
| `engine` | `HookEngine`: register/ignore/export-hook lists, pending→applied refresh, block/unblock refresh, clear, debug/SIGSEGV/logger switches, and the two-phase once-only `HookManager` lifecycle (`do_pre_hook_initialize`, `do_final_initialize` — including the binary's `enable_sigsegv_protection(!flag)` behaviour) |
| `soload` | `SoLoadMonitor`: install-once, `AddOnSoLoadCallback` registry (names as data), pause/resume, the verbatim monitored-loader symbol triples and monitor ignore patterns |
| `pthread` | `PthreadHook`: shrink-enabled flag, ignored-creator pattern set (null/empty clears, bad pattern rejected — the native semantics), install lifecycle (`Ignored` when shrink is off, exactly like the binary), resolved-originals bookkeeping, and `shrink_decision()` — the shrink helper's branch chain as a pure function — plus `record_pthread_create()` call bookkeeping |
| `pattern` | the regex subset the shipped patterns actually use (`.*`, escaped literals, trailing `$`), with `regcomp`-style validation; not a general regex engine |

### Scope limits (deliberate)

* **No patching.** Walking `/proc/self/maps`, parsing loaded ELFs,
  rewriting GOT/PLT slots (`xh_elf_hook`), hooking the linker's
  `dlopen`, the semi-dlfcn loader, and the fast unwinder are unsafe
  process-instrumentation internals; they are modelled as state and
  data only and documented here, never implemented. "Applied" means
  the bookkeeping consumed the registration at refresh.
* Callbacks are descriptors, never function pointers; no thread is
  ever created, shrunk, or hooked by this crate.
* Two port-level rules are stricter than the binary, and are flagged
  where they live: duplicate registrations are refused (the native
  list would silently double-apply), and `do_final_initialize`
  requires pre-initialization (the native JNI entries guard only
  against double-calls).
* The requested stack size is a parameter, and so is the default —
  but the default is a *lazily measured* runtime value in the
  binary (fresh-attr read, fallback `0xfc000` when that reads 0;
  modelled by `resolve_default_stack_size()`), while the other
  gate values are hardcoded in the binary and are therefore
  constants in the port, not parameters: the extra accepted size
  `0x104000`, the too-small shift test `size >> 14 != 0`, and the
  log's `PTHREAD_STACK_MIN` value 8192.

### Tests

Unit tests in each module plus `tests/api.rs` integration tests
(registration, duplicates/invalid input, lifecycle transitions,
blocked refresh, install-ignored vs installed, pattern-set clearing,
the full shrink decision chain — including the REA-audit corrections
(`0x104000` acceptance, the `size >> 14` too-small gate for sizes
16384–32767, null attr, the `/libhwui.so` suffix branch, and the
verbatim libstdc++ pattern) — and SO-load monitor behaviour).
**UNVERIFIED — awaiting CI**: written under the project's write-only
rule; not compiled or run locally.

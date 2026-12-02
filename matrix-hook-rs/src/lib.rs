//! # matrix_hook
//!
//! A pure-Rust, zero-dependency, **API-level** port of the two Tencent
//! Matrix hook libraries found only in the `armeabi-v7a` folder of the
//! SnapTube APK:
//!
//! | file | size | role |
//! |---|---|
//! | `libmatrix-hookcommon.so` | 173,912 B | the shared PLT/GOT hook engine (iQIYI xHook 1.1.12, statically linked libc++), the `HookManager` JNI layer, the SO-load monitor, a semi-`dlfcn` implementation, and a fast stack unwinder |
//! | `libmatrix-pthreadhook.so` | 13,912 B | a thin client of the common library: the `PthreadHook` JNI entries and a `pthread_create` replacement that shrinks thread stacks |
//!
//! The relationship is proven by the ELF data: the pthread library's
//! `DT_NEEDED` lists `libmatrix-hookcommon.so` first, and 12 of its 46
//! imports resolve to the common library's exports. The common library
//! does not depend on the pthread library. (Full RE evidence: the
//! crate's `README.md`.)
//!
//! ## What this port is — and is not
//!
//! This is a faithful port of the **API and bookkeeping model**:
//!
//! * hook descriptors (group, pathname regex, target symbol,
//!   replacement callback *as data*);
//! * registration / ignore / export-table-hook lists with validation
//!   and duplicate handling;
//! * the refresh lifecycle (pending → applied, block/unblock, clear);
//! * the two-phase, once-only `HookManager` JNI lifecycle;
//! * the SO-load monitor (install-once, pause/resume, callbacks);
//! * the pthread hook: install lifecycle (including the native
//!   "install ignored when shrink is disabled" behaviour), original
//!   symbol resolution bookkeeping, ignored-creator patterns, and the
//!   stack-shrink decision chain as a pure function.
//!
//! The actual instrumentation — walking `/proc/self/maps`, parsing
//! loaded ELFs, and rewriting GOT/PLT slots (`xh_elf_hook`), hooking
//! the linker's `dlopen`, unwinding stacks — is **explicitly out of
//! scope**: it is unsafe machine-level patching of a running process,
//! and this crate is `#![forbid(unsafe_code)]` with zero dependencies.
//! "Applied" in this model means "the bookkeeping says a refresh has
//! consumed this registration", never "memory was patched".
//!
//! ## Verification status
//!
//! **UNVERIFIED — awaiting CI.** Per the project's standing rule, no
//! local builds or tests were run for this crate; the test suite is
//! written and shipped, and is executed by GitHub Actions.

#![forbid(unsafe_code)]

pub mod engine;
pub mod hook;
pub mod pattern;
pub mod pthread;
pub mod soload;

pub use engine::{HookEngine, HookStatus, InitOutcome, RefreshOutcome, Registration};
pub use hook::{
    CallbackSig, ExportTableHook, HookDescriptor, HookError, IgnoreRule, Replacement,
    DEFAULT_GROUP, PTHREAD_HOOK_GROUP,
};
pub use pthread::{
    resolve_default_stack_size, shrink_decision, InstallOutcome, InstallState, PthreadHook,
    PthreadStats, ShrinkDecision, ALT_ACCEPTED_STACK_SIZE, DEFAULT_IGNORED_CREATOR_PATTERNS,
    FALLBACK_DEFAULT_STACK_SIZE, HOOKED_SYMBOL, HOOK_PATHNAME_REGEX, HWUI_CREATOR_SUFFIX,
    LOGGED_PTHREAD_STACK_MIN, MIN_SHRINKABLE_STACK_SIZE, RESOLVED_ORIGINALS, TARGET_LIBRARY,
    TOO_SMALL_SHIFT,
};
pub use soload::{SoLoadMonitor, MONITORED_LOADERS, MONITOR_IGNORE_PATTERNS};

/// The xHook version embedded in the common library
/// (`"libxhook 1.1.12 (arm)"` in `.rodata`).
pub const XHOOK_VERSION: &str = "1.1.12";

/// SONAME of the shared hook-engine library.
pub const HOOKCOMMON_SONAME: &str = "libmatrix-hookcommon.so";

/// SONAME of the pthread hook library.
pub const PTHREADHOOK_SONAME: &str = "libmatrix-pthreadhook.so";

/// The Java class the common library's JNI layer binds to
/// (`com/tencent/matrix/hook/HookManager`, from `.rodata`).
pub const HOOK_MANAGER_CLASS: &str = "com/tencent/matrix/hook/HookManager";

/// The Java class the pthread library's JNI entries belong to
/// (recovered from the four exported JNI symbol names).
pub const PTHREAD_HOOK_CLASS: &str = "com/tencent/matrix/hook/pthread/PthreadHook";

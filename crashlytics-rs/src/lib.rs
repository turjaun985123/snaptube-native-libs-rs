#![forbid(unsafe_code)]
//! # crashlytics-rs
//!
//! A pure-Rust, zero-dependency port of the four Firebase Crashlytics NDK
//! native libraries shipped in the SnapTube APK (arm64-v8a):
//!
//! | library | size | role (recovered) |
//! |---|---|---|
//! | `libcrashlytics-trampoline.so` | 9,584 B | standalone PIE executable; `dlopen`s the handler library named in `argv[1]` and tail-calls its `CrashpadHandlerMain` |
//! | `libcrashlytics-handler.so` | 185,960 B | JNI shim for `com.google.firebase.crashlytics.ndk.CrashpadMain`; forwards `main(String[])` arguments to `CrashpadHandlerMain` in the common library |
//! | `libcrashlytics-common.so` | 755,864 B | Google **Crashpad** proper: handler main, signal-handler installation, minidump writing, Crashpad report database, upload thread |
//! | `libcrashlytics.so` | 195,568 B | in-process client API: JNI registration for `JniNativeApi.nativeInit`, plus the C facade `external_api_initialize/set/log/set_user_id/dispose` forwarding to `FirebaseCrashlytics.log/setCustomKey/setUserId` |
//!
//! ## What this crate implements
//!
//! * [`uuid::Uuid`] — the report UUID whose text form is evidenced in the
//!   common library's format string
//!   `"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x"`.
//! * [`minidump::Minidump`] — the minidump container (header + stream
//!   directory + opaque streams) that Crashpad writes to `<uuid>.dmp`.
//! * [`db::CrashpadDb`] — the on-disk Crashpad report-database layout as
//!   evidenced by strings: `settings.dat`, `pending/`, `completed/`,
//!   `<uuid>.dmp`, `<uuid>.meta`, `attachments/`.
//! * [`session::SessionContext`] — breadcrumbs ring buffer, custom keys,
//!   log lines and user id: the data the Java API collects and the native
//!   `external_api_*` facade forwards.
//! * [`api`] — the JNI-equivalent facade: `NativeApi` mirroring the
//!   `external_api_*` C functions, the Crashpad handler command-line
//!   parser (from the handler's own `--help` text), and the trampoline's
//!   forwarding plan.
//! * [`capture`] — the std-only crash recorder: a panic hook that
//!   writes a crash artifact (report/session model + a minidump-style
//!   dump in the recovered container and database layout) for every
//!   Rust panic. This is a Rust-panic *adaptation*, honestly labelled
//!   in that module: the container and database are the recovered
//!   format, the trigger and stream payloads are not native Crashpad.
//! * [`handler`] — the runnable `CrashpadHandlerMain` argument
//!   behaviour, including both recovered `argc - 1` calling
//!   conventions (trampoline shift and JNI-shim extraction), plus the
//!   `crashpad_handler` binary target built on it.
//!
//! ## What this crate deliberately does not implement
//!
//! The signal-handler / `ptrace` crash-capture machinery of Crashpad
//! (`install_signal_handler_linker`, `install_signal_handler_java`,
//! the exception-handler server, the ptrace broker) is **out of scope
//! for safe Rust** — it needs `unsafe`, and this crate is
//! `#![forbid(unsafe_code)]`. It is represented only as documented
//! API surface in the README (see its "Platform boundary" section)
//! and in [`api`]. This crate never installs a signal handler, never
//! `ptrace`s a process, and cannot capture a native crash (SIGSEGV,
//! SIGABRT, …). What it captures instead is Rust panics, via the
//! safe [`capture`] panic hook.
//!
//! ## Verification status
//!
//! **UNVERIFIED — awaiting CI.** Per the user's standing rule for this
//! project, no local builds or tests were run. The tests in `tests/`
//! were written with the crate and are executed by GitHub Actions.

pub mod api;
pub mod capture;
pub mod db;
pub mod handler;
pub mod minidump;
pub mod session;
pub mod uuid;

/// Version string found in `libcrashlytics.so` (`.rodata` at `0x7dd6`),
/// logged at startup as `"Initializing libcrashlytics version %s"`.
pub const NATIVE_VERSION: &str = "3.2.0";

/// Android log tag used by `libcrashlytics.so` and
/// `libcrashlytics-handler.so` (direct evidence from `.rodata`).
pub const LOG_TAG: &str = "libcrashlytics";

/// Android log tag used by the trampoline executable
/// (`_ZZ4mainE4kTag` in its symbol table; direct evidence).
pub const TRAMPOLINE_LOG_TAG: &str = "libcrashlytics-trampoline";

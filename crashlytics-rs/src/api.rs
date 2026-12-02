//! The JNI-equivalent facade: the API surface the four libraries
//! expose to Java, recovered from exports, `.rodata` and dex.
//!
//! ## `libcrashlytics.so` — the in-process client
//!
//! Exports (`.dynsym`, all direct evidence):
//!
//! | address | size | name |
//! |---|---|---|
//! | `0x100d0` | 32 | `JNI_OnLoad` |
//! | `0x100f0` | 276 | `JNI_Init` |
//! | `0x10278` | 420 | `external_api_initialize` |
//! | `0x10488` | 12 | `external_api_dispose` |
//! | `0x1065c` | 156 | `external_api_set` |
//! | `0x106f8` | 144 | `external_api_log` |
//! | `0x10788` | 148 | `external_api_set_user_id` |
//! | `0x11544` | 116 | `CrashpadHandlerMain` (forwarder, see below) |
//!
//! `JNI_OnLoad` returns `JNI_VERSION_1_6` (`0x00010006`) when its
//! internal init succeeds and `-1` otherwise (disassembly: constant
//! `6 | 1<<16`, conditional-negated on the init result's low bit).
//!
//! `JNI_Init(JNIEnv*, jclass, jobjectArray)` is the body of the Java
//! native method `JniNativeApi.nativeInit(String[], Object): boolean`
//! (dex evidence). It reads three strings out of the array (indices
//! 2, 0, 1 — in that order), hands them to an internal initializer,
//! logs `"Initializing native crash handling %s."` with `"successful"`
//! or `"failed"` under tag `"libcrashlytics"`, and returns the
//! boolean. Which path each of the three strings carries was **not**
//! recovered; this port names them `args[0..3]` opaquely.
//!
//! `external_api_initialize(JNIEnv*, jobject)` (called reflectively —
//! see the Java side, `ndk/a` in dex) resolves
//! `com/google/firebase/crashlytics/FirebaseCrashlytics`, its static
//! `getInstance()`, and the instance methods `log`, `setCustomKey`,
//! `setUserId`; it allocates a 32-byte context holding the global
//! refs / method ids and returns it as an opaque handle (null on any
//! failure). `external_api_set(handle, key, value)`,
//! `external_api_log(handle, message)` and
//! `external_api_set_user_id(handle, id)` null-check every field of
//! the context and silently no-op when anything is unset — exactly
//! the behaviour [`NativeApi`] mirrors with `bool` returns.
//! `external_api_dispose(handle)` frees the context (12-byte thunk:
//! null check, then free).
//!
//! The `CrashpadHandlerMain` exported by this library is a *lazy
//! forwarder*: it resolves the same-named symbol from
//! `libcrashlytics-common.so` (located via `dladdr` on itself plus
//! the `"/libcrashlytics.so"` → sibling path strings, `dlopen` /
//! `dlsym`, error strings `"Could not load libcrashlytics-common.so"`,
//! `"Could not find %s in libcrashlytics-common.so"`,
//! `"Could not find self when loading libcrashlytics-common.so"`)
//! and tail-calls it, returning `-1` if resolution fails.
//!
//! ## `libcrashlytics-handler.so` — the handler-process shim
//!
//! Exports: `JNI_OnLoad @ 0xf998` (36 B, same shape as above) and
//! `JNI_Init @ 0xf9bc` (356 B). This is the JNI body behind
//! `com.google.firebase.crashlytics.ndk.CrashpadMain`, whose dex
//! methods are `main(String[])` and `crashpadMain(String[])`
//! (both `([Ljava/lang/String;)V`). `JNI_Init` converts the Java
//! string array to `argc`/`argv` (element 1 is treated specially —
//! it is consumed while building the argument vector, consistent
//! with it being the handler-library path), resolves
//! `CrashpadHandlerMain` from `libcrashlytics-common.so` (error
//! strings `"Could not load libcrashlytics-common.so from %s"`,
//! `"Could not find CrashpadHandlerMain in libcrashlytics-common.so"`),
//! calls it with `argc - 1` (element 1 was extracted from the
//! vector first), and on failure logs `"Unable to load necessary
//! components to capture crash"` under tag `"libcrashlytics"`.
//! This process is the out-of-process Crashpad handler: Android
//! starts it via `app_process` with `CrashpadMain.main` when a
//! native crash must be handled out of process.
//!
//! ## `libcrashlytics-trampoline.so` — the standalone trampoline
//!
//! Not a library at all: a PIE *executable* (entry `0x674`, interpreter
//! `/system/bin/linker64`, the only one of the four that is **not
//! stripped** — it retains `.symtab` and DWARF, naming its source
//! `handler_trampoline.cpp`). Its `main @ 0x6fc` (192 B):
//!
//! 1. with fewer than 2 arguments, logs
//!    `"usage: %s <path>"` at `ANDROID_LOG_FATAL` under tag
//!    `"libcrashlytics-trampoline"` and returns 1;
//! 2. otherwise `dlopen(argv[1], RTLD_GLOBAL | RTLD_NOW)` (flag word
//!    `0x101` in the disassembly), logging `"dlopen: %s"` on failure;
//! 3. `dlsym(handle, "CrashpadHandlerMain")`, logging
//!    `"(%s) dlsym: %s"` on failure;
//! 4. tail-calls it as `CrashpadHandlerMain(argc - 1, argv + 1)` —
//!    the handler library path becomes the handler's `argv[0]`.
//!
//! Crashpad uses this trampoline because the handler must be
//! exec'able as its own process while the real handler code lives in
//! a shared library.
//!
//! ## `libcrashlytics-common.so` — Crashpad itself
//!
//! Exports: `CrashpadHandlerMain @ 0x36b50` (344 B),
//! `install_signal_handler_linker @ 0x36dbc` (240 B) and
//! `install_signal_handler_java @ 0x36eac` (268 B). The first is
//! Crashpad's `HandlerMain(argc, argv)`: it parses the handler
//! command line (see [`HandlerArgs`]) and runs the exception-handler
//! server. The other two install Crashpad's signal handling in a
//! client process — one for the linker-namespace case, one for the
//! Java/ART case; their exact signal set was not enumerated from
//! this stripped build (the binary does import `sigaction`,
//! `sigaltstack` and `sigemptyset`, and Crashpad's
//! `util/posix/signals.cc` is among its source paths).
//!
//! **The signal-handler machinery is documented here, not ported:**
//! installing async signal handlers and `ptrace`-ing a crashing
//! process cannot be done in `#![forbid(unsafe_code)]` Rust, and this
//! crate does not pretend to capture crashes.

use crate::session::{CustomValue, SessionContext};

/// The in-process client facade — Rust counterpart of the
/// `external_api_*` C functions in `libcrashlytics.so`.
#[derive(Debug)]
pub struct NativeApi {
    context: Option<SessionContext>,
    init_args: Vec<String>,
}

impl NativeApi {
    /// An uninitialized API object (all calls no-op / return `false`,
    /// mirroring the native null-context checks).
    pub fn new() -> NativeApi {
        NativeApi {
            context: None,
            init_args: Vec::new(),
        }
    }

    /// Counterpart of `JniNativeApi.nativeInit(String[], Object)`
    /// → `JNI_Init` + `external_api_initialize`. Returns `false`
    /// (and stays uninitialized) when fewer than three argument
    /// strings are supplied — the native code unconditionally reads
    /// indices 0, 1 and 2 — or when already initialized.
    pub fn native_init(&mut self, args: &[String]) -> bool {
        if self.context.is_some() || args.len() < 3 {
            return false;
        }
        self.init_args = args.to_vec();
        self.context = Some(SessionContext::new());
        true
    }

    /// Whether `native_init` has succeeded.
    pub fn is_initialized(&self) -> bool {
        self.context.is_some()
    }

    /// The opaque init arguments, in the order Java passed them.
    pub fn init_args(&self) -> &[String] {
        &self.init_args
    }

    /// Counterpart of `external_api_set(handle, key, value)` →
    /// `FirebaseCrashlytics.setCustomKey`. Returns `false` when
    /// uninitialized (native: silent no-op).
    pub fn set(&mut self, key: &str, value: CustomValue) -> bool {
        match self.context.as_mut() {
            Some(ctx) => {
                ctx.set_custom_key(key, value);
                true
            }
            None => false,
        }
    }

    /// Counterpart of `external_api_log(handle, message)` →
    /// `FirebaseCrashlytics.log`. The timestamp is supplied by the
    /// caller (the Java side owns the clock). Returns `false` when
    /// uninitialized.
    pub fn log(&mut self, timestamp_ms: i64, message: &str) -> bool {
        match self.context.as_mut() {
            Some(ctx) => {
                ctx.log(timestamp_ms, message);
                true
            }
            None => false,
        }
    }

    /// Counterpart of `external_api_set_user_id(handle, id)` →
    /// `FirebaseCrashlytics.setUserId`. Returns `false` when
    /// uninitialized.
    pub fn set_user_id(&mut self, user_id: &str) -> bool {
        match self.context.as_mut() {
            Some(ctx) => {
                ctx.set_user_id(user_id);
                true
            }
            None => false,
        }
    }

    /// Read access to the session context, when initialized.
    pub fn context(&self) -> Option<&SessionContext> {
        self.context.as_ref()
    }

    /// Counterpart of `external_api_dispose(handle)`: drops the
    /// context. Safe to call when uninitialized (native: null check).
    pub fn dispose(&mut self) {
        self.context = None;
        self.init_args.clear();
    }
}

impl Default for NativeApi {
    fn default() -> Self {
        NativeApi::new()
    }
}

/// The trampoline's decision, as a pure value — the Rust counterpart
/// of `main` in `handler_trampoline.cpp` up to (but excluding) the
/// actual `dlopen`/`dlsym`/tail-call, which safe Rust cannot perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrampolinePlan {
    /// `argc < 2`: log `usage: <argv0> <path>` at fatal level, exit 1.
    Usage {
        /// The program name to print in the usage line (`argv[0]`).
        program: String,
    },
    /// Load `handler_library`, resolve `CrashpadHandlerMain`, and
    /// tail-call it with `forwarded_args` (whose first element is the
    /// library path itself, becoming the handler's `argv[0]`).
    Forward {
        /// `argv[1]` of the trampoline: the handler library to load.
        handler_library: String,
        /// `argv[1..]`: the argument vector for `CrashpadHandlerMain`.
        forwarded_args: Vec<String>,
    },
}

/// Computes the trampoline's plan from its argument vector
/// (`args[0]` is the program name, as in C `main`).
pub fn trampoline_plan(args: &[String]) -> TrampolinePlan {
    if args.len() < 2 {
        return TrampolinePlan::Usage {
            program: args.first().cloned().unwrap_or_default(),
        };
    }
    TrampolinePlan::Forward {
        handler_library: args[1].clone(),
        forwarded_args: args[1..].to_vec(),
    }
}

/// The Crashpad handler command line, parsed.
///
/// Every field comes from the handler's own `--help` output, which is
/// embedded verbatim in `libcrashlytics-common.so` (Crashpad's
/// `handler_main.cc`): `"Crashpad's exception handler server."` with
/// options `--annotation`, `--attachment`, `--database`,
/// `--initial-client-fd`, `--metrics-dir`, `--monitor-self`,
/// `--monitor-self-annotation`, `--monitor-self-argument`,
/// `--no-identify-client-via-url`, `--no-periodic-tasks`,
/// `--no-rate-limit`, `--no-upload-gzip`,
/// `--no-write-minidump-to-database`, `--sanitization-information`,
/// `--shared-client-connection`, `--trace-parent-with-exception`,
/// `--url`, `--write-minidump-to-log`, `--help`, `--version`.
/// `--database` is required (`"--database is required"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandlerArgs {
    /// `--database=PATH` (required).
    pub database: Option<String>,
    /// `--url=URL` — upload endpoint, used only when uploads are
    /// enabled for the database.
    pub url: Option<String>,
    /// `--annotation=KEY=VALUE` (repeatable) — process annotations
    /// put into every crash report.
    pub annotations: Vec<(String, String)>,
    /// `--attachment=FILE_PATH` (repeatable) — files attached to
    /// every crash report.
    pub attachments: Vec<String>,
    /// `--metrics-dir=DIR`.
    pub metrics_dir: Option<String>,
    /// `--initial-client-fd=FD`.
    pub initial_client_fd: Option<i32>,
    /// `--monitor-self` — run a second handler watching the first.
    pub monitor_self: bool,
    /// `--no-identify-client-via-url`.
    pub no_identify_client_via_url: bool,
    /// `--no-periodic-tasks`.
    pub no_periodic_tasks: bool,
    /// `--no-rate-limit`.
    pub no_rate_limit: bool,
    /// `--no-upload-gzip`.
    pub no_upload_gzip: bool,
    /// `--no-write-minidump-to-database`.
    pub no_write_minidump_to_database: bool,
    /// `--write-minidump-to-log`.
    pub write_minidump_to_log: bool,
    /// `--shared-client-connection`.
    pub shared_client_connection: bool,
}

impl HandlerArgs {
    /// Parses handler arguments (excluding the program name).
    /// Accepts both `--flag=value` and `--flag value` forms.
    /// Returns `Err` with a message for unknown options, missing
    /// values, a malformed `--annotation` (needs `KEY=VALUE`), a
    /// non-numeric `--initial-client-fd`, or a missing `--database`.
    pub fn parse(args: &[String]) -> Result<HandlerArgs, String> {
        let mut out = HandlerArgs::default();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            let (name, inline_value) = match arg.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (arg.as_str(), None),
            };
            let mut take_value = |i: &mut usize| -> Result<String, String> {
                if let Some(v) = &inline_value {
                    return Ok(v.clone());
                }
                *i += 1;
                args.get(*i)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {}", name))
            };
            match name {
                "--database" => out.database = Some(take_value(&mut i)?),
                "--url" => out.url = Some(take_value(&mut i)?),
                "--metrics-dir" => out.metrics_dir = Some(take_value(&mut i)?),
                "--attachment" => {
                    let v = take_value(&mut i)?;
                    out.attachments.push(v);
                }
                "--annotation" => {
                    let v = take_value(&mut i)?;
                    let (k, val) = v
                        .split_once('=')
                        .ok_or_else(|| "--annotation requires KEY=VALUE".to_string())?;
                    out.annotations.push((k.to_string(), val.to_string()));
                }
                "--monitor-self-annotation" => {
                    // Accepted and validated like --annotation; the
                    // native handler applies it to the monitor's own
                    // reports, which this port does not model.
                    let v = take_value(&mut i)?;
                    if v.split_once('=').is_none() {
                        return Err(
                            "--monitor-self-annotation requires KEY=VALUE".to_string()
                        );
                    }
                }
                "--monitor-self-argument" => {
                    take_value(&mut i)?;
                }
                "--sanitization-information" => {
                    take_value(&mut i)?;
                }
                "--trace-parent-with-exception" => {
                    take_value(&mut i)?;
                }
                "--initial-client-fd" => {
                    let v = take_value(&mut i)?;
                    out.initial_client_fd = Some(
                        v.parse::<i32>()
                            .map_err(|_| "failed to parse --initial-client-fd".to_string())?,
                    );
                }
                "--monitor-self" => out.monitor_self = true,
                "--no-identify-client-via-url" => out.no_identify_client_via_url = true,
                "--no-periodic-tasks" => out.no_periodic_tasks = true,
                "--no-rate-limit" => out.no_rate_limit = true,
                "--no-upload-gzip" => out.no_upload_gzip = true,
                "--no-write-minidump-to-database" => {
                    out.no_write_minidump_to_database = true
                }
                "--write-minidump-to-log" => out.write_minidump_to_log = true,
                "--shared-client-connection" => out.shared_client_connection = true,
                "--help" | "--version" => {}
                other => return Err(format!("unknown option: {}", other)),
            }
            i += 1;
        }
        if out.database.is_none() {
            return Err("--database is required".to_string());
        }
        Ok(out)
    }
}

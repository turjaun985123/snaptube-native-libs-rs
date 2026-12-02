//! The runnable handler entry point: `CrashpadHandlerMain`'s
//! command-line behaviour, as recovered, minus the server itself.
//!
//! ## The `argc - 1` shim quirk (recovered, both call sites)
//!
//! Nobody calls `CrashpadHandlerMain(argc, argv)` with a plain
//! process `argv`. Both recovered callers shift the vector first:
//!
//! * **Trampoline** (`libcrashlytics-trampoline.so`, `main`):
//!   `dlopen(argv[1])`, resolve `CrashpadHandlerMain`, tail-call it
//!   as `CrashpadHandlerMain(argc - 1, argv + 1)`. The handler
//!   library path becomes the handler's `argv[0]`; the trampoline's
//!   own program name is dropped.
//!   → [`trampoline_to_handler_argv`]
//! * **Handler JNI shim** (`libcrashlytics-handler.so`, behind
//!   `CrashpadMain.crashpadMain(String[])`): element **1** of the
//!   Java array — the `libcrashlytics-common.so` path — is extracted
//!   while the C vector is built (it is the path the shim loads the
//!   symbol *from*, error string `"Could not load
//!   libcrashlytics-common.so from %s"`), and the handler is called
//!   with `argc - 1` and the remaining elements: element 1 is **not**
//!   passed on. Unlike the trampoline, the extracted path does not
//!   become the handler's `argv[0]`.
//!   → [`jni_to_handler_argv`]
//!
//! [`crashpad_handler_main`] therefore takes the vector **as the
//! handler receives it**: element 0 is the program/library name and
//! is not an option; elements 1.. are the handler options parsed by
//! [`HandlerArgs::parse`].
//!
//! ## What "running" means here
//!
//! Parsing, `--help` and `--version` are implemented exactly. A
//! successfully parsed invocation yields
//! [`HandlerMainOutcome::Run`]; actually *serving* — waiting on the
//! client socket, `ptrace`-attaching to a crashing process,
//! snapshotting it — is the platform boundary described in the
//! README and is not implemented in safe Rust. The
//! `crashpad_handler` binary target demonstrates the boundary: on
//! `Run` it opens the requested database, reports its state, states
//! that the server loop is not implemented, and exits.

use crate::api::HandlerArgs;

/// The `--help` text surface: the description line and option names
/// are verbatim from the help embedded in
/// `libcrashlytics-common.so`; the one-line glosses are the help
/// text's own where one was recovered, plain summaries otherwise.
pub const HANDLER_HELP: &str = "\
Crashpad's exception handler server.
Usage: CrashpadHandlerMain [options]

Options:
  --annotation=KEY=VALUE          process annotation for every report (repeatable)
  --attachment=FILE_PATH          file attached to every report (repeatable)
  --database=PATH                 crash report database (required)
  --initial-client-fd=FD          initial client file descriptor
  --metrics-dir=DIR               metrics directory
  --monitor-self                  run a second handler watching the first
  --monitor-self-annotation=KEY=VALUE
  --monitor-self-argument=ARG
  --no-identify-client-via-url
  --no-periodic-tasks
  --no-rate-limit
  --no-upload-gzip                do not gzip upload bodies
  --no-write-minidump-to-database
  --sanitization-information=ADDRESS
  --shared-client-connection
  --trace-parent-with-exception=ADDRESS
  --url=URL                       upload endpoint (only if uploads are enabled for the database)
  --write-minidump-to-log
  --help                          show this help
  --version                       show the native version string
";

/// The outcome of one [`crashpad_handler_main`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandlerMainOutcome {
    /// Arguments parsed; the handler would now open the database and
    /// serve. The server loop itself is not implemented (see module
    /// docs).
    Run(HandlerArgs),
    /// `--help` was requested.
    Help,
    /// `--version` was requested.
    Version,
    /// Usage or parse failure; the message mirrors the native
    /// handler's error style (e.g. `"--database is required"`).
    Error(String),
}

impl HandlerMainOutcome {
    /// The process exit code the native entry points use for this
    /// outcome: 0 for help/version and for a successfully parsed
    /// `Run`, 1 for errors (the trampoline likewise returns 1 on its
    /// usage/load failures).
    pub fn exit_code(&self) -> i32 {
        match self {
            HandlerMainOutcome::Run(_) => 0,
            HandlerMainOutcome::Help => 0,
            HandlerMainOutcome::Version => 0,
            HandlerMainOutcome::Error(_) => 1,
        }
    }
}

/// `CrashpadHandlerMain`, argument handling only.
///
/// `argv` is the vector **as received by the handler** (after a
/// caller's `argc - 1` shift, see module docs): `argv[0]` is the
/// program/library name, `argv[1..]` are options. `--help` /
/// `--version` anywhere in the options win over parsing, matching
/// the native handler's early handling of both.
pub fn crashpad_handler_main(argv: &[String]) -> HandlerMainOutcome {
    if argv.is_empty() {
        return HandlerMainOutcome::Error(
            "CrashpadHandlerMain called with no arguments".to_string(),
        );
    }
    let options = &argv[1..];
    if options.iter().any(|a| a == "--help") {
        return HandlerMainOutcome::Help;
    }
    if options.iter().any(|a| a == "--version") {
        return HandlerMainOutcome::Version;
    }
    match HandlerArgs::parse(options) {
        Ok(args) => HandlerMainOutcome::Run(args),
        Err(message) => HandlerMainOutcome::Error(message),
    }
}

/// The trampoline's `argc - 1, argv + 1` shift: given the
/// trampoline's full argument vector, returns the vector the handler
/// receives — the handler library path first, then the remaining
/// arguments. `None` when the trampoline has no library path
/// (`argc < 2`, its usage-error case).
pub fn trampoline_to_handler_argv(trampoline_argv: &[String]) -> Option<Vec<String>> {
    if trampoline_argv.len() < 2 {
        return None;
    }
    Some(trampoline_argv[1..].to_vec())
}

/// [`crashpad_handler_main`] fed through the trampoline shift.
/// A missing library path is the trampoline's usage error,
/// `"usage: <program> <path>"`.
pub fn crashpad_handler_main_from_trampoline(
    trampoline_argv: &[String],
) -> HandlerMainOutcome {
    match trampoline_to_handler_argv(trampoline_argv) {
        Some(handler_argv) => crashpad_handler_main(&handler_argv),
        None => {
            let program = trampoline_argv.first().cloned().unwrap_or_default();
            HandlerMainOutcome::Error(format!("usage: {} <path>", program))
        }
    }
}

/// The handler JNI shim's `argc - 1` shift: given the Java
/// `String[]` as an argument vector, returns the vector the handler
/// receives — element 1 (the `libcrashlytics-common.so` path, which
/// the shim consumes itself) removed, every other element in order.
/// `None` when there is no element 1 to extract.
pub fn jni_to_handler_argv(java_args: &[String]) -> Option<Vec<String>> {
    if java_args.len() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity(java_args.len() - 1);
    out.push(java_args[0].clone());
    out.extend_from_slice(&java_args[2..]);
    Some(out)
}

/// [`crashpad_handler_main`] fed through the JNI shim shift.
/// A missing library-path element is the shim's load failure,
/// `"Unable to load necessary components to capture crash"`.
pub fn crashpad_handler_main_from_jni(java_args: &[String]) -> HandlerMainOutcome {
    match jni_to_handler_argv(java_args) {
        Some(handler_argv) => crashpad_handler_main(&handler_argv),
        None => HandlerMainOutcome::Error(
            "Unable to load necessary components to capture crash".to_string(),
        ),
    }
}

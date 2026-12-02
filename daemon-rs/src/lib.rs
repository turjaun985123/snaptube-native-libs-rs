//! Safe Rust API model of SnapTube's `libdaemon_api20.so` and
//! `libdaemon_api21.so` (arm64) — the MarsDaemon-style keep-alive JNI
//! libraries in `com.snaptube.ads.keeper.nativ`.
//!
//! **Scope / safety posture.** The native libraries' real work is
//! process manipulation (`fork`/`execlp`/`kill`, file locks, inotify
//! watches). This crate deliberately does **none** of that. It models
//! the recovered API surface as safe, pure data and functions:
//!
//! * parameter validation exactly as the JNI entry points do it
//!   (any `NULL` string argument → log-and-return, per-variant text);
//! * the pure string/number helpers both libraries share
//!   (`str_stitching`, `get_version`'s `atoi` of
//!   `ro.build.version.sdk`);
//! * the `/proc` scan logic of api20's `find_pid_by_name` and the
//!   victim filter of `kill_zombie_process`, over caller-supplied
//!   entries (this crate never opens `/proc`);
//! * *plan builders* that return, as data, the exact argument vectors
//!   and handshake steps the native code would use —
//!   [`api20_child_argv`], [`am_startservice_argv`],
//!   [`lock_retry_plan`], the inotify event decoding — without
//!   executing any of them;
//! * the JNI protocol constants (callback name/descriptor, field
//!   name/signature) recovered from the binaries.
//!
//! Reverse-engineering evidence (addresses, disassembly notes, the
//! api20↔api21 diff) is in this crate's `README.md`.
//!
//! **Lifecycle addition.** On top of the pure model, this crate now
//! also implements a *working* daemon lifecycle mirroring the api21
//! design with safe `std` APIs only — see the "Real daemon lifecycle"
//! section below ([`DaemonConfig`], [`start_daemon`],
//! [`daemon_status`], [`stop_daemon`], [`run_daemon_loop`]). The
//! model functions above remain pure and unchanged.
//!
//! `#![forbid(unsafe_code)]`, zero dependencies.

#![forbid(unsafe_code)]

use core::fmt;

// ---------------------------------------------------------------------------
// Variant identity
// ---------------------------------------------------------------------------

/// Which native library a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Variant {
    /// `libdaemon_api20.so` — pipe/`fork` design for API < 21 devices.
    Api20,
    /// `libdaemon_api21.so` — file-lock + inotify design for API ≥ 21.
    Api21,
}

impl Variant {
    /// `System.loadLibrary` name used by the Java class (`daemon_api20`
    /// / `daemon_api21`, as found in the dex string pool).
    pub fn library_name(self) -> &'static str {
        match self {
            Variant::Api20 => "daemon_api20",
            Variant::Api21 => "daemon_api21",
        }
    }

    /// ELF `SONAME`.
    pub fn soname(self) -> &'static str {
        match self {
            Variant::Api20 => "libdaemon_api20.so",
            Variant::Api21 => "libdaemon_api21.so",
        }
    }

    /// Fully-qualified Java class declaring the native method.
    pub fn jni_class(self) -> &'static str {
        match self {
            Variant::Api20 => "com.snaptube.ads.keeper.nativ.NativeDaemonAPI20",
            Variant::Api21 => "com.snaptube.ads.keeper.nativ.NativeDaemonAPI21",
        }
    }

    /// Mangled JNI export name.
    pub fn jni_symbol(self) -> &'static str {
        match self {
            Variant::Api20 => {
                "Java_com_snaptube_ads_keeper_nativ_NativeDaemonAPI20_doDaemon"
            }
            Variant::Api21 => {
                "Java_com_snaptube_ads_keeper_nativ_NativeDaemonAPI21_doDaemon"
            }
        }
    }

    /// Number of `String` parameters of `doDaemon`: 3 on api20,
    /// 4 on api21 (verified in both the ELF and the dex).
    pub fn do_daemon_arity(self) -> usize {
        match self {
            Variant::Api20 => 3,
            Variant::Api21 => 4,
        }
    }

    /// JNI descriptor of `doDaemon`.
    pub fn do_daemon_descriptor(self) -> &'static str {
        match self {
            Variant::Api20 => "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
            Variant::Api21 => {
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
            }
        }
    }

    /// Exact message logged (priority 6 / ERROR, tag `Daemon`) when any
    /// `doDaemon` parameter is `NULL`. The two builds differ here:
    /// api20 prefixes `native `, api21 does not.
    pub fn null_params_message(self) -> &'static str {
        match self {
            Variant::Api20 => "native doDaemon parameters cannot be NULL !",
            Variant::Api21 => "parameters cannot be NULL !",
        }
    }

    /// Android SDK level this variant is selected for, as encoded by
    /// the class split itself: api20 serves SDK < 21, api21 SDK ≥ 21.
    /// (Both libraries still read `ro.build.version.sdk` at runtime
    /// for the `am startservice` argument shape; see
    /// [`am_startservice_argv`].)
    pub fn serves_sdk(self, sdk: i32) -> bool {
        match self {
            Variant::Api20 => sdk < 21,
            Variant::Api21 => sdk >= 21,
        }
    }
}

impl fmt::Display for Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Variant::Api20 => "api20",
            Variant::Api21 => "api21",
        })
    }
}

/// Log tag used by every `__android_log_print` call in both libraries.
pub const LOG_TAG: &str = "Daemon";
/// `__android_log_print` priority used for errors in both libraries
/// (ANDROID_LOG_ERROR).
pub const LOG_PRIO_ERROR: i32 = 6;
/// `__android_log_print` priority used for informational messages
/// (ANDROID_LOG_DEBUG).
pub const LOG_PRIO_DEBUG: i32 = 3;

/// Java callback invoked by both libraries when the watched peer
/// dies: `NativeDaemonBase.onDaemonDead()V` (looked up with
/// `GetMethodID(thiz_class, name, "()V")` in `java_callback`).
pub const ON_DAEMON_DEAD_METHOD: &str = "onDaemonDead";
/// Descriptor used for that callback lookup.
pub const ON_DAEMON_DEAD_DESCRIPTOR: &str = "()V";
/// Field read by the shared `get_context` helper.
pub const CONTEXT_FIELD_NAME: &str = "mContext";
/// Signature used for that field lookup.
pub const CONTEXT_FIELD_SIGNATURE: &str = "Landroid/content/Context;";
/// Method used by the shared `get_package_name` helper.
pub const GET_PACKAGE_NAME_METHOD: &str = "getPackageName";
/// Descriptor used for that method lookup.
pub const GET_PACKAGE_NAME_DESCRIPTOR: &str = "()Ljava/lang/String;";
/// System property read by the shared `get_version` helper.
pub const SDK_PROPERTY: &str = "ro.build.version.sdk";

// ---------------------------------------------------------------------------
// Shared pure helpers (present, byte-identical in logic, in both libraries)
// ---------------------------------------------------------------------------

/// `str_stitching(a, b, c)` — the shared helper at api20 `0x199c` /
/// api21 `0x1774`: `malloc(strlen(a)+strlen(b)+strlen(c)+1)` then
/// `strcpy`+`strcat`+`strcat`. Returns `NULL` only on `malloc`
/// failure; the Rust model always succeeds and simply concatenates.
pub fn str_stitching(a: &str, b: &str, c: &str) -> String {
    let mut out = String::with_capacity(a.len() + b.len() + c.len());
    out.push_str(a);
    out.push_str(b);
    out.push_str(c);
    out
}

/// C `atoi` semantics, as used by the shared `get_version` helper
/// (api20 `0x1940` / api21 `0x1718`) on the result of
/// `__system_property_get("ro.build.version.sdk", buf)`: skip leading
/// whitespace, accept one optional sign, consume decimal digits, stop
/// at the first non-digit; no digits → 0. Overflow wraps, as the
/// native `atoi` result is used as a plain `int` comparison operand.
pub fn atoi(s: &str) -> i32 {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut negative = false;
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        negative = bytes[i] == b'-';
        i += 1;
    }
    let mut value: i32 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value
            .wrapping_mul(10)
            .wrapping_add((bytes[i] - b'0') as i32);
        i += 1;
    }
    if negative {
        value.wrapping_neg()
    } else {
        value
    }
}

/// `get_version()` model: parse an SDK level from a
/// `ro.build.version.sdk` property value.
pub fn sdk_version_from_property(property_value: &str) -> i32 {
    atoi(property_value)
}

/// The component argument built by the shared `start_service` helper
/// before it `execlp`s `am`: `str_stitching(package, "/", service)`.
pub fn service_component(package: &str, service: &str) -> String {
    str_stitching(package, "/", service)
}

/// The exact `am` argument vector `start_service` (api20 `0x1bd0` /
/// api21 `0x19a8`, logic identical in both) execs in its child:
///
/// * SDK **> 16 or == 0** (unknown): `am startservice --user 0 -n <component>`
/// * SDK **1..=16**: `am startservice -n <component>`
///
/// Returned as data only; this crate never execs anything.
pub fn am_startservice_argv(sdk: i32, component: &str) -> Vec<String> {
    let mut argv: Vec<String> = vec!["am".to_string(), "startservice".to_string()];
    if sdk > 16 || sdk == 0 {
        argv.push("--user".to_string());
        argv.push("0".to_string());
    }
    argv.push("-n".to_string());
    argv.push(component.to_string());
    argv
}

// ---------------------------------------------------------------------------
// Parameter validation (the doDaemon entry contract)
// ---------------------------------------------------------------------------

/// Why a `doDaemon` request was rejected. Both native entry points
/// return `void`; rejection is observable only as the log line named
/// by [`Variant::null_params_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamError {
    /// Argument at `index` (0-based, in JNI order after `env`/`thiz`)
    /// was `NULL`. The native code checks the arguments in order and
    /// bails on the first null.
    NullArgument {
        /// Which variant rejected the call.
        variant: Variant,
        /// 0-based index of the null argument.
        index: usize,
    },
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParamError::NullArgument { variant, index } => write!(
                f,
                "{} doDaemon argument {} is NULL: {}",
                variant,
                index,
                variant.null_params_message()
            ),
        }
    }
}

impl std::error::Error for ParamError {}

fn check_args(variant: Variant, args: &[Option<&str>]) -> Result<(), ParamError> {
    for (index, arg) in args.iter().enumerate() {
        if arg.is_none() {
            return Err(ParamError::NullArgument { variant, index });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// api20 model — pipes + fork + exec of a daemon executable
// ---------------------------------------------------------------------------

/// Process name passed to `kill_zombie_process` at the start of
/// api20's `doDaemon`, and used as `argv[0]` for the exec'd daemon
/// executable.
pub const ZOMBIE_PROCESS_NAME: &str = "mars_d";

/// The two pipes api20's `doDaemon` creates before forking. Descriptors
/// are carried as data so plans can be built and tested; this crate
/// never creates a pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeFds {
    /// First pipe: `(read_end, write_end)`.
    pub pipe1: (i32, i32),
    /// Second pipe: `(read_end, write_end)`.
    pub pipe2: (i32, i32),
}

/// Validated api20 `doDaemon` parameters, named by their native role:
///
/// 1. `process_arg` — passed after `-p` in the child argv;
/// 2. `service_arg` — passed after `-s` in the child argv;
/// 3. `daemon_executable` — the file the child `execlp`s.
///
/// (The release dex carries no parameter names; roles are assigned
/// from the disassembly, see README.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRequest20<'a> {
    /// Argument 1: value of the child's `-p` flag.
    pub process_arg: &'a str,
    /// Argument 2: value of the child's `-s` flag.
    pub service_arg: &'a str,
    /// Argument 3: executable path passed as `execlp`'s file.
    pub daemon_executable: &'a str,
}

impl<'a> DaemonRequest20<'a> {
    /// Validate raw JNI arguments exactly as the native entry does:
    /// any `None` (Java `null`) is rejected, in order.
    pub fn from_jni_args(
        process_arg: Option<&'a str>,
        service_arg: Option<&'a str>,
        daemon_executable: Option<&'a str>,
    ) -> Result<Self, ParamError> {
        check_args(
            Variant::Api20,
            &[process_arg, service_arg, daemon_executable],
        )?;
        Ok(DaemonRequest20 {
            process_arg: process_arg.unwrap_or_default(),
            service_arg: service_arg.unwrap_or_default(),
            daemon_executable: daemon_executable.unwrap_or_default(),
        })
    }
}

/// The exact child argv api20's `doDaemon` builds for
/// `execlp(daemon_executable, …)` at `0x18dc`, with the four pipe
/// descriptors formatted with `"%d"` (via `__vsprintf_chk`):
///
/// `mars_d -p <arg1> -s <arg2> -p1r <pipe1.read> -p1w <pipe1.write>
///         -p2r <pipe2.read> -p2w <pipe2.write>`
///
/// Returned as data only; this crate never forks or execs.
pub fn api20_child_argv(req: &DaemonRequest20<'_>, fds: PipeFds) -> Vec<String> {
    vec![
        ZOMBIE_PROCESS_NAME.to_string(),
        "-p".to_string(),
        req.process_arg.to_string(),
        "-s".to_string(),
        req.service_arg.to_string(),
        "-p1r".to_string(),
        fds.pipe1.0.to_string(),
        "-p1w".to_string(),
        fds.pipe1.1.to_string(),
        "-p2r".to_string(),
        fds.pipe2.0.to_string(),
        "-p2w".to_string(),
        fds.pipe2.1.to_string(),
    ]
}

/// What the api20 parent does after the fork (at `0x17ec`): close
/// pipe1's write end and pipe2's read end, then block reading up to
/// 100 bytes from pipe1's read end; when the read returns (peer gone)
/// it logs `Watch >>>>CHILD<<<< Dead !!!` and fires `onDaemonDead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentWatch20 {
    /// Descriptors the parent closes, in order.
    pub close_fds: [i32; 2],
    /// Descriptor the parent reads from.
    pub watch_fd: i32,
    /// Maximum bytes of the parent's single `read` (buffer is 100).
    pub read_capacity: usize,
}

/// Build the parent-side watch plan for the given pipes.
pub fn api20_parent_watch(fds: PipeFds) -> ParentWatch20 {
    ParentWatch20 {
        close_fds: [fds.pipe1.1, fds.pipe2.0],
        watch_fd: fds.pipe1.0,
        read_capacity: 100,
    }
}

/// Log line emitted when api20's first `pipe()` fails.
pub const PIPE1_ERROR_MESSAGE: &str = "pipe1 create error";
/// Log line emitted when api20's second `pipe()` fails.
pub const PIPE2_ERROR_MESSAGE: &str = "pipe2 create error";
/// Log line emitted by the api20 parent when its watch read returns.
pub const CHILD_DEAD_MESSAGE: &str = "Watch >>>>CHILD<<<< Dead !!!";

// ---------------------------------------------------------------------------
// api20 /proc scan — find_pid_by_name + kill_zombie_process (pure logic)
// ---------------------------------------------------------------------------

/// One `/proc/<entry>` observation supplied by the caller. This crate
/// never reads `/proc`; the scan logic is modelled over data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEntry {
    /// Directory entry name under `/proc` (e.g. `"1234"`).
    pub dir_name: String,
    /// First line of `/proc/<entry>/cmdline` as read by `fgets`
    /// (may be empty if the file could not be read — the native code
    /// skips such entries).
    pub cmdline: Option<String>,
}

/// The `sscanf(cmdline, "%[^-]", out)` step of `find_pid_by_name`:
/// the process name is the prefix of the cmdline up to (not
/// including) the first `'-'`. Returns `None` when the scanset
/// matches zero characters (cmdline empty or starting with `'-'`),
/// which is the case where the native `sscanf` returns 0; the native
/// code then compares against an uninitialised buffer — modelled
/// here, conservatively, as "no match".
pub fn scanset_name_prefix(cmdline: &str) -> Option<&str> {
    let prefix = match cmdline.find('-') {
        Some(pos) => &cmdline[..pos],
        None => cmdline,
    };
    if prefix.is_empty() {
        None
    } else {
        Some(prefix)
    }
}

/// `find_pid_by_name(name, out)` (api20 `0x1364`) modelled purely:
/// iterate entries in order; skip `.`/`..`-style names and any entry
/// whose first byte is not an ASCII digit (the native test is
/// `entry[0] - ':'` unsigned-wrapping trickery that accepts exactly
/// `'0'..='9'`); for the rest, compare the scanset prefix of the
/// cmdline with `name` and collect `atoi(dir_name)` on equality.
/// The native function also writes a terminating `0` after the last
/// match and returns the match count; the model returns the vector
/// of matched pids in scan order.
pub fn find_pid_by_name(entries: &[ProcEntry], name: &str) -> Vec<i32> {
    let mut out: Vec<i32> = Vec::new();
    for entry in entries {
        let first = match entry.dir_name.as_bytes().first() {
            Some(b) => *b,
            None => continue,
        };
        if !first.is_ascii_digit() {
            continue;
        }
        let cmdline = match entry.cmdline.as_deref() {
            Some(c) => c,
            None => continue,
        };
        match scanset_name_prefix(cmdline) {
            Some(prefix) if prefix == name => out.push(atoi(&entry.dir_name)),
            _ => {}
        }
    }
    out
}

/// Signal sent by `kill_zombie_process` (api20 `0x1594`):
/// `kill(pid, 15)` — SIGTERM. Named as data; this crate sends no
/// signals.
pub const ZOMBIE_KILL_SIGNAL: i32 = 15;

/// The victim filter of `kill_zombie_process`: from the pids found
/// for the zombie name, keep those `>= 2` and different from both
/// the caller's pid and its parent pid, preserving order.
pub fn zombie_victims(pids: &[i32], self_pid: i32, parent_pid: i32) -> Vec<i32> {
    pids.iter()
        .copied()
        .filter(|&pid| pid >= 2 && pid != self_pid && pid != parent_pid)
        .collect()
}

// ---------------------------------------------------------------------------
// api21 model — file locks + indicator files + inotify
// ---------------------------------------------------------------------------

/// Validated api21 `doDaemon` parameters, named by their native role:
///
/// 1. `own_lock_file` — locked first by `lock_file`, with retries;
/// 2. `peer_lock_file` — locked after the indicator handshake; if
///    that lock *succeeds* the peer is considered dead;
/// 3. `own_indicator_file` — created if missing at handshake start;
/// 4. `peer_indicator_file` — awaited, then removed, at handshake.
///
/// (The release dex carries no parameter names; roles are assigned
/// from the disassembly, see README.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonRequest21<'a> {
    /// Argument 1: own lock file path.
    pub own_lock_file: &'a str,
    /// Argument 2: peer lock file path.
    pub peer_lock_file: &'a str,
    /// Argument 3: own indicator file path.
    pub own_indicator_file: &'a str,
    /// Argument 4: peer indicator file path.
    pub peer_indicator_file: &'a str,
}

impl<'a> DaemonRequest21<'a> {
    /// Validate raw JNI arguments exactly as the native entry does:
    /// any `None` (Java `null`) is rejected, in order.
    pub fn from_jni_args(
        own_lock_file: Option<&'a str>,
        peer_lock_file: Option<&'a str>,
        own_indicator_file: Option<&'a str>,
        peer_indicator_file: Option<&'a str>,
    ) -> Result<Self, ParamError> {
        check_args(
            Variant::Api21,
            &[
                own_lock_file,
                peer_lock_file,
                own_indicator_file,
                peer_indicator_file,
            ],
        )?;
        Ok(DaemonRequest21 {
            own_lock_file: own_lock_file.unwrap_or_default(),
            peer_lock_file: peer_lock_file.unwrap_or_default(),
            own_indicator_file: own_indicator_file.unwrap_or_default(),
            peer_indicator_file: peer_indicator_file.unwrap_or_default(),
        })
    }
}

/// Delay between api21 lock retries: `usleep(0x2710)` = 10,000 µs.
pub const LOCK_RETRY_DELAY_MICROS: u32 = 10_000;
/// Poll delay while waiting for the peer indicator file in
/// `notify_and_waitfor`: `usleep(0x3e8)` = 1,000 µs.
pub const INDICATOR_POLL_DELAY_MICROS: u32 = 1_000;
/// Total `lock_file` attempts for the own lock file in api21's
/// `doDaemon`: one initial attempt plus two retries; the log lines
/// say `try again as 1 times` / `as 2 times` before those retries,
/// and after the third failure it logs `try again as 3 times`,
/// sleeps once more, then logs
/// `Persistent lock myself failed and exit` and returns.
pub const LOCK_TOTAL_ATTEMPTS: usize = 3;

/// Outcome of modelling api21's own-lock retry loop over a sequence
/// of per-attempt results (`true` = `flock` succeeded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockPlan {
    /// The lock was acquired on attempt `attempt` (1-based).
    Acquired {
        /// 1-based attempt that succeeded.
        attempt: usize,
        /// Total microseconds slept before that attempt.
        slept_micros: u32,
    },
    /// All attempts failed; the native code logs
    /// `Persistent lock myself failed and exit` and returns.
    GaveUp {
        /// Attempts made (always [`LOCK_TOTAL_ATTEMPTS`] when enough
        /// results were supplied).
        attempts: usize,
        /// Total microseconds slept between attempts.
        slept_micros: u32,
    },
    /// The supplied result slice ended before a decision was reached.
    OutOfResults {
        /// Attempts consumed.
        attempts: usize,
    },
}

/// Model api21's own-lock loop (at `0x15d8`): attempt; on failure log
/// `Persistent lock myself failed and try again as %d times` (the
/// failure of attempt N logs N), sleep 10,000 µs, and retry, up to
/// [`LOCK_TOTAL_ATTEMPTS`] attempts. After the third failure the
/// same log/sleep happens once more and the function then logs the
/// give-up line and returns *without* proceeding to the handshake —
/// so a give-up reports 3 sleeps. Success at any point proceeds.
pub fn lock_retry_plan(results: &[bool]) -> LockPlan {
    let mut slept: u32 = 0;
    for (i, &ok) in results.iter().enumerate() {
        let attempt = i + 1;
        if ok {
            return LockPlan::Acquired {
                attempt,
                slept_micros: slept,
            };
        }
        // Every failure is followed by the "try again" log + sleep,
        // including the last one (which then gives up).
        slept += LOCK_RETRY_DELAY_MICROS;
        if attempt == LOCK_TOTAL_ATTEMPTS {
            return LockPlan::GaveUp {
                attempts: attempt,
                slept_micros: slept,
            };
        }
    }
    LockPlan::OutOfResults {
        attempts: results.len(),
    }
}

/// `lock_file` (api21 `0x148c`) semantics as a pure predicate model:
/// open the file (creating it with mode `0o400` if missing — native
/// `open(path, O_CREAT, 0x100)`), then `flock(fd, 2)` (`LOCK_EX`).
/// Returns 1 / `true` when the lock was acquired, 0 / `false`
/// otherwise. Here it simply re-exports the caller's observed
/// result so plans compose; it performs no I/O.
pub fn lock_file_result(flock_succeeded: bool) -> bool {
    flock_succeeded
}

/// Mode used when `lock_file` creates the lock file: `0x100` =
/// `0o400` (read-only owner) in the native `open` call.
pub const LOCK_FILE_CREATE_MODE: u32 = 0o400;
/// Mode used when `notify_and_waitfor` creates the own indicator
/// file: `0x180` = `0o600`.
pub const INDICATOR_FILE_CREATE_MODE: u32 = 0o600;

/// What `notify_daemon_observer(flag, path)` (api21 `0x13d4`) does,
/// as data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserverSignalAction {
    /// `flag & 0xFF != 0`: remove the file immediately.
    RemoveNow,
    /// `flag & 0xFF == 0`: spin opening the file until it exists,
    /// then remove it.
    WaitUntilExistsThenRemove,
}

/// Model the branch in `notify_daemon_observer`: only the low byte
/// of the flag is tested (`tst w0, #0xff`).
pub fn observer_signal_action(flag: i32) -> ObserverSignalAction {
    if flag & 0xff != 0 {
        ObserverSignalAction::RemoveNow
    } else {
        ObserverSignalAction::WaitUntilExistsThenRemove
    }
}

/// Watch mask used by `waitfor_self_observer` (api21 `0x12cc`):
/// `inotify_add_watch(fd, path, 0xfff)` — `IN_ALL_EVENTS`.
pub const INOTIFY_WATCH_MASK: u32 = 0xfff;
/// The single mask value `waitfor_self_observer` waits for:
/// it loops on `read` until an event whose `mask` field equals
/// exactly `4` (`IN_ATTRIB`) arrives, then logs and returns.
pub const INOTIFY_DEAD_MASK: u32 = 0x4;

/// A decoded 16-byte `struct inotify_event` header (the native code
/// allocates exactly 16 bytes and reads one header at a time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InotifyEvent {
    /// Watch descriptor.
    pub wd: i32,
    /// Event mask (offset 4 — the field the native loop compares).
    pub mask: u32,
    /// Cookie.
    pub cookie: u32,
    /// Length of the following name, if any.
    pub len: u32,
}

/// Decode one little-endian inotify event header. Returns `None`
/// for slices shorter than 16 bytes.
pub fn parse_inotify_event(bytes: &[u8]) -> Option<InotifyEvent> {
    if bytes.len() < 16 {
        return None;
    }
    let word = |at: usize| -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };
    Some(InotifyEvent {
        wd: word(0) as i32,
        mask: word(4),
        cookie: word(8),
        len: word(12),
    })
}

/// Whether an event ends `waitfor_self_observer`'s wait: the native
/// comparison is exact equality with [`INOTIFY_DEAD_MASK`].
pub fn event_ends_wait(event: &InotifyEvent) -> bool {
    event.mask == INOTIFY_DEAD_MASK
}

/// Log line emitted by api21 when the daemon peer is declared dead
/// (sic — the misspelling `Daed` and the five `<` are in the binary).
pub const DAEMON_DEAD_MESSAGE: &str = "Watch >>>>DAEMON<<<<< Daed !!";
/// Log line emitted when the observer indicator is seen ready.
pub const OBSERVER_READY_MESSAGE: &str = "Watched >>>>OBSERVER<<<< has been ready...";
/// Log line emitted by `waitfor_self_observer` when the watched file
/// already exists before watching starts.
pub const OBSERVER_READY_BEFORE_MESSAGE: &str =
    "Watched >>>>OBSERVER<<<< has been ready before watching...";
/// Log line emitted after the final own-lock failure.
pub const LOCK_GIVE_UP_MESSAGE: &str = "Persistent lock myself failed and exit";

// ---------------------------------------------------------------------------
// Real daemon lifecycle (api21 model, safe std only)
// ---------------------------------------------------------------------------
//
// This section turns the api21 design recovered above into working
// code, using only safe `std` APIs:
//
// * **Single instance** — the daemon holds an exclusive advisory lock
//   (`std::fs::File::try_lock`, stable since Rust 1.89) on a lock
//   file for its whole lifetime, mirroring api21's `lock_file` /
//   `flock(LOCK_EX)`. The lock is released automatically when the
//   holding process exits, exactly like the native design.
// * **Readiness handshake** — the daemon creates an *indicator file*
//   once it is up, mirroring `notify_and_waitfor`'s own-indicator
//   creation. The starter **polls** for that file with a timeout.
//   Substitution: the native observer side uses inotify
//   (`waitfor_self_observer`); polling is used here instead because
//   `std` has no inotify binding and the crate is zero-dependency.
//   The observable protocol (file appears ⇒ peer ready) is the same.
// * **Status** — a daemon counts as running when the lock is held
//   *and* the ready indicator exists. Process liveness is checked
//   only for a child this process spawned (`Child::try_wait`);
//   `std` offers no safe way to probe an arbitrary pid, and this
//   crate does not read `/proc`.
// * **Graceful stop** — the starter writes a *stop indicator file*;
//   the daemon polls for it and exits by itself, removing its ready
//   indicator. No signal is ever sent by default, preserving the
//   recovered api21 posture (api21 has no `kill` import at all).
//   [`DaemonHandle::terminate`] is the single, explicitly opt-in
//   exception: it calls `Child::kill` on a child this process
//   spawned, and only when the caller chooses it.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// File name (inside the work directory) of the single-instance lock.
pub const LOCK_FILE_NAME: &str = "daemon.lock";
/// File name of the readiness indicator the daemon creates when up.
pub const READY_FILE_NAME: &str = "daemon.ready";
/// File name of the stop indicator the daemon watches for.
pub const STOP_FILE_NAME: &str = "daemon.stop";
/// File name the daemon writes its pid into (informational only;
/// liveness is never decided from this file alone).
pub const PID_FILE_NAME: &str = "daemon.pid";
/// Environment variable the starter sets for the helper process,
/// carrying the work directory (the `--work-dir` argument is also
/// passed; the helper accepts either).
pub const WORK_DIR_ENV: &str = "DAEMON_RS_WORK_DIR";

/// Configuration for one daemon instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Directory holding the lock / indicator / pid files. Created
    /// on start if missing. Use one directory per daemon instance.
    pub work_dir: PathBuf,
    /// Helper executable to spawn (e.g. this crate's `daemon-helper`
    /// binary). The starter appends `--work-dir <work_dir>` to the
    /// arguments and sets [`WORK_DIR_ENV`]; a custom command must
    /// accept one of those — the bundled helper accepts both.
    pub command: PathBuf,
    /// Extra arguments passed to `command`, before `--work-dir`.
    pub args: Vec<String>,
    /// How long [`start_daemon`] waits for the ready indicator.
    pub ready_timeout: Duration,
    /// How long a stop request waits for the daemon to exit.
    pub stop_timeout: Duration,
    /// Poll interval for indicator files and child liveness.
    pub poll_interval: Duration,
}

impl DaemonConfig {
    /// Config with conservative defaults: 10 s ready timeout, 10 s
    /// stop timeout, 25 ms poll interval, no extra arguments.
    pub fn new(work_dir: PathBuf, command: PathBuf) -> Self {
        DaemonConfig {
            work_dir,
            command,
            args: Vec::new(),
            ready_timeout: Duration::from_secs(10),
            stop_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(25),
        }
    }

    /// Replace the extra helper arguments.
    pub fn with_args(mut self, args: Vec<String>) -> Self {
        self.args = args;
        self
    }

    /// Replace the ready/stop timeouts.
    pub fn with_timeouts(mut self, ready: Duration, stop: Duration) -> Self {
        self.ready_timeout = ready;
        self.stop_timeout = stop;
        self
    }

    /// Path of the single-instance lock file.
    pub fn lock_path(&self) -> PathBuf {
        self.work_dir.join(LOCK_FILE_NAME)
    }

    /// Path of the readiness indicator file.
    pub fn ready_path(&self) -> PathBuf {
        self.work_dir.join(READY_FILE_NAME)
    }

    /// Path of the stop indicator file.
    pub fn stop_path(&self) -> PathBuf {
        self.work_dir.join(STOP_FILE_NAME)
    }

    /// Path of the informational pid file.
    pub fn pid_path(&self) -> PathBuf {
        self.work_dir.join(PID_FILE_NAME)
    }
}

/// Observed state of a daemon instance, from the lock + indicator
/// files (plus, where a [`DaemonHandle`] is involved, child liveness).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStatus {
    /// Lock held and ready indicator present: the daemon is up.
    Running,
    /// Lock held but no ready indicator yet: daemon is starting.
    Starting,
    /// Ready indicator present but the lock is free: leftover files
    /// from a daemon that died without cleaning up.
    Stale,
    /// Neither lock held nor indicator present.
    Stopped,
}

/// Errors of the real lifecycle functions.
#[derive(Debug)]
pub enum LifecycleError {
    /// A daemon already holds the lock for this work directory;
    /// single-instance enforcement refused the operation.
    AlreadyRunning {
        /// Lock file that is already held.
        lock_path: PathBuf,
    },
    /// The spawned helper exited before creating its ready indicator.
    ExitedEarly {
        /// Command that was spawned.
        command: PathBuf,
    },
    /// A wait (ready handshake or graceful stop) exceeded its timeout.
    Timeout {
        /// What was being waited for.
        waiting_for: &'static str,
        /// The timeout that elapsed.
        timeout: Duration,
    },
    /// Underlying I/O failure (spawn, file creation, …).
    Io(io::Error),
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LifecycleError::AlreadyRunning { lock_path } => write!(
                f,
                "daemon already running (lock file held): {}",
                lock_path.display()
            ),
            LifecycleError::ExitedEarly { command } => write!(
                f,
                "daemon helper exited before signalling readiness: {}",
                command.display()
            ),
            LifecycleError::Timeout {
                waiting_for,
                timeout,
            } => write!(f, "timed out after {:?} waiting for {}", timeout, waiting_for),
            LifecycleError::Io(err) => write!(f, "daemon lifecycle I/O error: {}", err),
        }
    }
}

impl std::error::Error for LifecycleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LifecycleError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for LifecycleError {
    fn from(err: io::Error) -> Self {
        LifecycleError::Io(err)
    }
}

fn remove_if_exists(path: &Path) -> Result<(), LifecycleError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LifecycleError::Io(err)),
    }
}

/// Is the lock at `lock_path` currently held by some process?
/// Probes with a non-blocking try-lock and releases it immediately
/// when it was free, so probing never disturbs a running daemon
/// (and never blocks).
fn lock_is_held(lock_path: &Path) -> Result<bool, LifecycleError> {
    if !lock_path.exists() {
        return Ok(false);
    }
    let file = match OpenOptions::new().read(true).write(true).open(lock_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(LifecycleError::Io(err)),
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(false)
        }
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(err)) => Err(LifecycleError::Io(err)),
    }
}

/// Poll `condition` every `interval` until it returns `true` or
/// `timeout` elapses. Returns whether the condition was met. This is
/// the polling substitution for the native inotify wait.
fn wait_until(
    timeout: Duration,
    interval: Duration,
    mut condition: impl FnMut() -> Result<bool, LifecycleError>,
) -> Result<bool, LifecycleError> {
    let deadline = Instant::now() + timeout;
    loop {
        if condition()? {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        std::thread::sleep(interval.min(deadline - now));
    }
}

/// Current status of the daemon described by `config`, judged from
/// the lock and indicator files only (no child handle needed, so
/// this also works for a daemon started by another process).
pub fn daemon_status(config: &DaemonConfig) -> Result<DaemonStatus, LifecycleError> {
    let held = lock_is_held(&config.lock_path())?;
    let ready = config.ready_path().exists();
    Ok(match (held, ready) {
        (true, true) => DaemonStatus::Running,
        (true, false) => DaemonStatus::Starting,
        (false, true) => DaemonStatus::Stale,
        (false, false) => DaemonStatus::Stopped,
    })
}

/// Start the daemon: enforce single instance, spawn the helper via
/// `std::process::Command`, and wait (polling) for its ready
/// indicator. On success the returned [`DaemonHandle`] owns the
/// child process handle.
///
/// Refuses with [`LifecycleError::AlreadyRunning`] when the lock is
/// already held. Stale indicator/stop files from a previous, dead
/// daemon are removed before spawning.
pub fn start_daemon(config: &DaemonConfig) -> Result<DaemonHandle, LifecycleError> {
    if config.command.as_os_str().is_empty() {
        return Err(LifecycleError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "daemon command must not be empty",
        )));
    }
    std::fs::create_dir_all(&config.work_dir)?;
    if lock_is_held(&config.lock_path())? {
        return Err(LifecycleError::AlreadyRunning {
            lock_path: config.lock_path(),
        });
    }
    // Clear leftovers of a previous (dead) daemon so the handshake
    // below can only be satisfied by the process we are about to spawn.
    remove_if_exists(&config.ready_path())?;
    remove_if_exists(&config.stop_path())?;
    remove_if_exists(&config.pid_path())?;

    let mut child = Command::new(&config.command)
        .args(&config.args)
        .arg("--work-dir")
        .arg(&config.work_dir)
        .env(WORK_DIR_ENV, &config.work_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let ready_path = config.ready_path();
    let lock_path = config.lock_path();
    let met = wait_until(config.ready_timeout, config.poll_interval, || {
        if child.try_wait()?.is_some() {
            return Err(LifecycleError::ExitedEarly {
                command: config.command.clone(),
            });
        }
        Ok(ready_path.exists() && lock_is_held(&lock_path)?)
    });
    match met {
        Ok(true) => Ok(DaemonHandle {
            config: config.clone(),
            child,
        }),
        Ok(false) => {
            // Ask the (presumably stuck) helper to exit by itself;
            // never kill it from here.
            let _ = File::create(config.stop_path());
            Err(LifecycleError::Timeout {
                waiting_for: "daemon ready indicator",
                timeout: config.ready_timeout,
            })
        }
        Err(err) => Err(err),
    }
}

/// Request a graceful stop of a daemon started by any process:
/// write the stop indicator and poll until the daemon has exited
/// (lock released and ready indicator removed). Idempotent —
/// stopping an already-stopped daemon succeeds.
pub fn stop_daemon(config: &DaemonConfig) -> Result<(), LifecycleError> {
    if daemon_status(config)? == DaemonStatus::Stopped {
        return Ok(());
    }
    std::fs::create_dir_all(&config.work_dir)?;
    File::create(config.stop_path())?;
    let stopped = wait_until(config.stop_timeout, config.poll_interval, || {
        Ok(daemon_status(config)? == DaemonStatus::Stopped)
    })?;
    if stopped {
        Ok(())
    } else {
        Err(LifecycleError::Timeout {
            waiting_for: "daemon to stop",
            timeout: config.stop_timeout,
        })
    }
}

/// Handle to a daemon spawned by [`start_daemon`]. Dropping the
/// handle does **not** stop the daemon (mirroring the native design,
/// where the daemon outlives its starter); use [`DaemonHandle::stop`]
/// or [`stop_daemon`] for a graceful shutdown.
#[derive(Debug)]
pub struct DaemonHandle {
    config: DaemonConfig,
    child: Child,
}

impl DaemonHandle {
    /// The configuration this daemon was started with.
    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    /// Operating-system pid of the spawned helper process.
    pub fn child_id(&self) -> u32 {
        self.child.id()
    }

    /// Status combining child liveness with the lock/indicator
    /// protocol: a child that has exited reports
    /// [`DaemonStatus::Stopped`] regardless of leftover files.
    pub fn status(&mut self) -> Result<DaemonStatus, LifecycleError> {
        if self.child.try_wait()?.is_some() {
            return Ok(DaemonStatus::Stopped);
        }
        daemon_status(&self.config)
    }

    /// Whether the daemon is currently up (child alive, lock held,
    /// ready indicator present).
    pub fn is_running(&mut self) -> Result<bool, LifecycleError> {
        Ok(self.status()? == DaemonStatus::Running)
    }

    /// Graceful stop: write the stop indicator the daemon watches
    /// for, then poll until the child exits on its own. Sends no
    /// signal. On timeout the error is returned and the daemon is
    /// left running (the caller may retry, or explicitly opt in to
    /// [`DaemonHandle::terminate`]).
    pub fn stop(&mut self) -> Result<(), LifecycleError> {
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        File::create(self.config.stop_path())?;
        let timeout = self.config.stop_timeout;
        let interval = self.config.poll_interval;
        let exited = wait_until(timeout, interval, || {
            Ok(self.child.try_wait()?.is_some())
        })?;
        if exited {
            Ok(())
        } else {
            Err(LifecycleError::Timeout {
                waiting_for: "daemon child to exit after stop indicator",
                timeout,
            })
        }
    }

    /// **Opt-in force termination.** Kills the spawned child via
    /// `Child::kill` and waits for it to be reaped. This is the only
    /// place in the lifecycle that forces a process to die; it is
    /// *not* part of the normal stop path and exists only for
    /// callers that explicitly choose it (e.g. after a graceful
    /// [`DaemonHandle::stop`] timed out). The api21 design this
    /// mirrors sends no signals at all.
    pub fn terminate(&mut self) -> Result<(), LifecycleError> {
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        self.child.kill()?;
        self.child.wait()?;
        Ok(())
    }
}

/// Daemon side of the lifecycle — the body of the bundled
/// `daemon-helper` binary, exposed so custom helpers can reuse it:
///
/// 1. create the work directory and take the single-instance lock
///    (non-blocking; [`LifecycleError::AlreadyRunning`] if held);
/// 2. clear any stale stop indicator, write the pid file, then
///    create the ready indicator (the readiness handshake);
/// 3. poll for the stop indicator and exit cleanly when it appears,
///    removing the ready/pid/stop files. The lock is held for the
///    whole loop and released when this function returns / the
///    process exits.
pub fn run_daemon_loop(
    work_dir: &Path,
    poll_interval: Duration,
) -> Result<(), LifecycleError> {
    std::fs::create_dir_all(work_dir)?;
    let lock_path = work_dir.join(LOCK_FILE_NAME);
    let ready_path = work_dir.join(READY_FILE_NAME);
    let stop_path = work_dir.join(STOP_FILE_NAME);
    let pid_path = work_dir.join(PID_FILE_NAME);

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    match lock_file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(LifecycleError::AlreadyRunning { lock_path });
        }
        Err(TryLockError::Error(err)) => return Err(LifecycleError::Io(err)),
    }

    // Clear a stop request left over from a previous incarnation
    // *before* signalling readiness, so any stop file seen after the
    // ready indicator exists is a live request for this run.
    remove_if_exists(&stop_path)?;
    std::fs::write(&pid_path, std::process::id().to_string())?;
    File::create(&ready_path)?;

    while !stop_path.exists() {
        std::thread::sleep(poll_interval);
    }

    // Graceful self-exit: remove our indicators, then release the
    // lock simply by dropping the file (process exit would too).
    let _ = std::fs::remove_file(&ready_path);
    let _ = std::fs::remove_file(&pid_path);
    let _ = std::fs::remove_file(&stop_path);
    let _ = lock_file.unlock();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stitching_concatenates_three_parts() {
        assert_eq!(str_stitching("ab", "/", "cd"), "ab/cd");
        assert_eq!(str_stitching("", "", ""), "");
    }

    #[test]
    fn atoi_matches_c_semantics() {
        assert_eq!(atoi("21"), 21);
        assert_eq!(atoi("  16x"), 16);
        assert_eq!(atoi(""), 0);
        assert_eq!(atoi("abc"), 0);
        assert_eq!(atoi("-3"), -3);
        assert_eq!(atoi("+9"), 9);
    }

    #[test]
    fn variant_metadata() {
        assert_eq!(Variant::Api20.do_daemon_arity(), 3);
        assert_eq!(Variant::Api21.do_daemon_arity(), 4);
        assert!(Variant::Api20.serves_sdk(19));
        assert!(!Variant::Api20.serves_sdk(21));
        assert!(Variant::Api21.serves_sdk(21));
        assert!(!Variant::Api21.serves_sdk(20));
    }
}

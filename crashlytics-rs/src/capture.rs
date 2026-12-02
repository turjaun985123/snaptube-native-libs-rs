//! Std-only crash capture: a Rust **panic-hook** recorder.
//!
//! ## Honesty box — recovered format vs. Rust-panic adaptation
//!
//! Recovered from the native libraries (see the crate README):
//!
//! * crashes are stored as `<uuid>.dmp` + `<uuid>.meta` pairs in the
//!   Crashpad report database ([`crate::db::CrashpadDb`], `pending/`
//!   state, prepare → write → finish lifecycle);
//! * the `.dmp` file is the standard minidump *container* (32-byte
//!   `"MDMP"` header + stream directory) implemented by
//!   [`crate::minidump::Minidump`];
//! * report metadata carries Crashpad-style simple annotations
//!   (string → string), here the session's custom keys / user id plus
//!   the panic annotations documented on [`CrashRecorder`].
//!
//! Rust-panic adaptation (NOT part of the recovered native format):
//!
//! * the *trigger* is [`std::panic::set_hook`], not a signal. The
//!   native pipeline captures crashes with signal handlers and a
//!   `ptrace` broker in a separate handler process; that machinery
//!   needs `unsafe` and is deliberately not implemented (README,
//!   "Platform boundary").
//! * the stream *payloads* are this port's own line-oriented text
//!   encodings. Native Crashpad payloads are per-stream C structs
//!   (system info, exception, thread/module lists) whose layouts were
//!   not recovered field-by-field. The exception stream here holds
//!   text fields (`message`, `thread`, `location`, …), and the two
//!   breadcrumb/session streams use port-private stream-type numbers
//!   ([`panic_stream_type`]). Nothing in a dump written by this
//!   module should be read as a byte-compatible native Crashpad
//!   thread/register/memory snapshot — it is a *minidump-style*
//!   artifact in the recovered container and database layout.
//! * a Rust panic is not a native crash: there are no registers, no
//!   fault address, no signal number and no stack memory to record,
//!   and none are fabricated.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::db::{CrashpadDb, DbError, ReportMetadata};
use crate::minidump::Minidump;
use crate::session::{CustomValue, SessionContext};
use crate::uuid::Uuid;

/// Port-private minidump stream types used only by this module's
/// panic adaptation. They are deliberately far outside the standard
/// stream numbering in [`crate::minidump::stream_type`] so they can
/// never be confused with a recovered native stream.
pub mod panic_stream_type {
    /// Breadcrumb ring snapshot (text payload, see module docs).
    pub const BREADCRUMBS: u32 = 0x4352_4243;
    /// Log ring + custom keys + user id snapshot (text payload).
    pub const SESSION: u32 = 0x4352_5345;
}

/// One recorded Rust panic, in plain data. Built from a panic hook's
/// payload/location/thread, or constructed directly (tests, manual
/// `recordException`-style reports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanicRecord {
    /// The panic message (`&str`/`String` payload; a fixed placeholder
    /// for non-string payloads).
    pub message: String,
    /// Name of the panicking thread (`"<unnamed>"` when unset).
    pub thread_name: String,
    /// Source file of the panic location, when known.
    pub location_file: Option<String>,
    /// Source line of the panic location, when known.
    pub location_line: Option<u32>,
    /// Source column of the panic location, when known.
    pub location_column: Option<u32>,
    /// When the panic was observed, milliseconds since the Unix epoch.
    pub timestamp_ms: i64,
}

impl PanicRecord {
    /// A record with no location, for direct construction.
    pub fn new(message: &str, thread_name: &str, timestamp_ms: i64) -> PanicRecord {
        PanicRecord {
            message: message.to_string(),
            thread_name: thread_name.to_string(),
            location_file: None,
            location_line: None,
            location_column: None,
            timestamp_ms,
        }
    }

    /// `file:line:column` for the location, omitting unknown parts;
    /// `None` when no part is known.
    pub fn location_string(&self) -> Option<String> {
        let file = self.location_file.as_ref()?;
        let mut out = file.clone();
        if let Some(line) = self.location_line {
            let _ = write!(out, ":{}", line);
            if let Some(column) = self.location_column {
                let _ = write!(out, ":{}", column);
            }
        }
        Some(out)
    }
}

/// Escapes a value for this module's line-oriented stream payloads:
/// backslash first, then newline / carriage return as `\n` / `\r`.
fn escape_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Builds the minidump-style dump for one panic (see the module-level
/// honesty box for exactly which parts are recovered and which are
/// the panic adaptation). Streams, in directory order:
///
/// 1. [`crate::minidump::stream_type::EXCEPTION`] — text payload with
///    `kind=rust_panic`, `message`, `thread`, `timestamp_ms` and the
///    location fields when known;
/// 2. [`panic_stream_type::BREADCRUMBS`] — one group of
///    `breadcrumb.<i>.timestamp_ms/category/message` lines per entry,
///    oldest first, preceded by `breadcrumb.count`;
/// 3. [`panic_stream_type::SESSION`] — `user_id` (when set), one
///    `custom_key.<key>` line per custom key, and one group of
///    `log.<i>.timestamp_ms/message` lines per log entry.
pub fn panic_minidump(record: &PanicRecord, session: &SessionContext) -> Minidump {
    let mut exception = String::new();
    exception.push_str("kind=rust_panic\n");
    let _ = writeln!(exception, "message={}", escape_field(&record.message));
    let _ = writeln!(exception, "thread={}", escape_field(&record.thread_name));
    let _ = writeln!(exception, "timestamp_ms={}", record.timestamp_ms);
    if let Some(file) = &record.location_file {
        let _ = writeln!(exception, "location_file={}", escape_field(file));
    }
    if let Some(line) = record.location_line {
        let _ = writeln!(exception, "location_line={}", line);
    }
    if let Some(column) = record.location_column {
        let _ = writeln!(exception, "location_column={}", column);
    }

    let mut breadcrumbs = String::new();
    let _ = writeln!(
        breadcrumbs,
        "breadcrumb.count={}",
        session.breadcrumbs().len()
    );
    for (i, crumb) in session.breadcrumbs().iter().enumerate() {
        let _ = writeln!(
            breadcrumbs,
            "breadcrumb.{}.timestamp_ms={}",
            i, crumb.timestamp_ms
        );
        let _ = writeln!(
            breadcrumbs,
            "breadcrumb.{}.category={}",
            i,
            escape_field(&crumb.category)
        );
        let _ = writeln!(
            breadcrumbs,
            "breadcrumb.{}.message={}",
            i,
            escape_field(&crumb.message)
        );
    }

    let mut session_text = String::new();
    if let Some(user_id) = session.user_id() {
        let _ = writeln!(session_text, "user_id={}", escape_field(user_id));
    }
    for (key, value) in session.custom_keys() {
        let _ = writeln!(
            session_text,
            "custom_key.{}={}",
            key,
            escape_field(&value.to_annotation_string())
        );
    }
    let logs: Vec<&(i64, String)> = session.logs().collect();
    let _ = writeln!(session_text, "log.count={}", logs.len());
    for (i, (timestamp_ms, message)) in logs.iter().enumerate() {
        let _ = writeln!(session_text, "log.{}.timestamp_ms={}", i, timestamp_ms);
        let _ = writeln!(session_text, "log.{}.message={}", i, escape_field(message));
    }

    let timestamp_unix = if record.timestamp_ms > 0 {
        (record.timestamp_ms / 1000) as u32
    } else {
        0
    };
    let mut dump = Minidump::new(timestamp_unix);
    dump.add_stream(
        crate::minidump::stream_type::EXCEPTION,
        exception.into_bytes(),
    );
    dump.add_stream(panic_stream_type::BREADCRUMBS, breadcrumbs.into_bytes());
    dump.add_stream(panic_stream_type::SESSION, session_text.into_bytes());
    dump
}

static REPORT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generates a report id for a panic artifact. The native code draws
/// random UUIDs from `/dev/urandom`; std-only safe Rust has no
/// randomness source, so this port derives the id from the
/// observation time, the process id and a process-wide atomic
/// counter — unique within a process run, **not** random and not a
/// recovered behaviour.
pub fn next_report_id(timestamp_ms: i64) -> Uuid {
    let seq = REPORT_COUNTER.fetch_add(1, Ordering::SeqCst) as u128;
    let time_part = timestamp_ms as u128;
    let pid_part = std::process::id() as u128;
    let value = (seq << 64) ^ (time_part << 16) ^ pid_part ^ 0x4352_5041_4e49_4301u128;
    Uuid::from_u128(value)
}

/// Records one panic into a Crashpad database, using the recovered
/// lifecycle: `prepare_report` (`.meta` in `pending/`) →
/// `write_dump` (the minidump-style `.dmp`) → `finish_report`.
///
/// The `.meta` annotations are the session's annotations (custom
/// keys + `user_id`, via [`SessionContext::to_annotations`]) plus:
///
/// * `crash.kind` = `rust_panic`
/// * `capture.mechanism` = `panic_hook` (or the value passed to
///   [`record_panic_with_mechanism`])
/// * `panic.message`, `panic.thread`, and `panic.location` when the
///   record carries a location.
///
/// Returns the new report's id.
pub fn record_panic(
    db: &CrashpadDb,
    session: &SessionContext,
    record: &PanicRecord,
) -> Result<Uuid, DbError> {
    record_panic_with_mechanism(db, session, record, "panic_hook")
}

/// As [`record_panic`], with an explicit `capture.mechanism`
/// annotation (e.g. `"manual"` for a directly constructed record).
pub fn record_panic_with_mechanism(
    db: &CrashpadDb,
    session: &SessionContext,
    record: &PanicRecord,
    mechanism: &str,
) -> Result<Uuid, DbError> {
    let id = next_report_id(record.timestamp_ms);
    let creation_time_unix = record.timestamp_ms / 1000;
    let mut meta = ReportMetadata::new(id, creation_time_unix);
    meta.annotations = session.to_annotations();
    meta.annotations
        .insert("crash.kind".to_string(), "rust_panic".to_string());
    meta.annotations
        .insert("capture.mechanism".to_string(), mechanism.to_string());
    meta.annotations
        .insert("panic.message".to_string(), record.message.clone());
    meta.annotations
        .insert("panic.thread".to_string(), record.thread_name.clone());
    if let Some(location) = record.location_string() {
        meta.annotations.insert("panic.location".to_string(), location);
    }
    let dump = panic_minidump(record, session);
    db.prepare_report(&meta)?;
    db.write_dump(id, &dump.to_bytes())?;
    db.finish_report(id)?;
    Ok(id)
}

/// Milliseconds since the Unix epoch from the system clock (0 if the
/// clock is before the epoch).
pub fn now_timestamp_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

/// The shared crash recorder: one [`CrashpadDb`] plus the live
/// [`SessionContext`] the app keeps filling with breadcrumbs, logs,
/// custom keys and the user id. Cloneable; all clones share the same
/// database handle and session.
///
/// Typical use:
///
/// ```text
/// let db = CrashpadDb::create(database_path)?;
/// let recorder = CrashRecorder::new(db);
/// recorder.add_breadcrumb(0, "navigation", "opened settings");
/// recorder.install_panic_hook();
/// ```
pub struct CrashRecorder {
    inner: Arc<RecorderInner>,
}

struct RecorderInner {
    db: CrashpadDb,
    session: Mutex<SessionContext>,
}

impl Clone for CrashRecorder {
    fn clone(&self) -> CrashRecorder {
        CrashRecorder {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl CrashRecorder {
    /// A recorder over `db` with a fresh, empty session context.
    pub fn new(db: CrashpadDb) -> CrashRecorder {
        CrashRecorder::with_session(db, SessionContext::new())
    }

    /// A recorder over `db` with an existing session context.
    pub fn with_session(db: CrashpadDb, session: SessionContext) -> CrashRecorder {
        CrashRecorder {
            inner: Arc::new(RecorderInner {
                db,
                session: Mutex::new(session),
            }),
        }
    }

    /// The database reports are written to.
    pub fn db(&self) -> &CrashpadDb {
        &self.inner.db
    }

    /// Runs `f` against the live session context. A poisoned lock is
    /// recovered (the guarded data is plain values; a panic while
    /// holding it cannot corrupt the encodings).
    pub fn with_session_mut<R>(&self, f: impl FnOnce(&mut SessionContext) -> R) -> R {
        let mut guard = self
            .inner
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }

    /// A snapshot (clone) of the current session context.
    pub fn session_snapshot(&self) -> SessionContext {
        self.with_session_mut(|session| session.clone())
    }

    /// Records a breadcrumb in the live session.
    pub fn add_breadcrumb(&self, timestamp_ms: i64, category: &str, message: &str) {
        self.with_session_mut(|s| s.add_breadcrumb(timestamp_ms, category, message));
    }

    /// Appends a log line to the live session.
    pub fn log(&self, timestamp_ms: i64, message: &str) {
        self.with_session_mut(|s| s.log(timestamp_ms, message));
    }

    /// Sets a custom key in the live session.
    pub fn set_custom_key(&self, key: &str, value: CustomValue) {
        self.with_session_mut(|s| s.set_custom_key(key, value));
    }

    /// Sets the user id in the live session.
    pub fn set_user_id(&self, user_id: &str) {
        self.with_session_mut(|s| s.set_user_id(user_id));
    }

    /// Records `record` against a snapshot of the live session.
    /// This is exactly what the panic hook calls.
    pub fn record(&self, record: &PanicRecord) -> Result<Uuid, DbError> {
        let session = self.session_snapshot();
        record_panic(&self.inner.db, &session, record)
    }

    /// Installs this recorder as the process panic hook.
    ///
    /// On every subsequent panic (in any thread) the hook:
    ///
    /// 1. builds a [`PanicRecord`] from the panic payload, location
    ///    and current thread name, stamped with the wall clock;
    /// 2. writes the crash artifact via [`CrashRecorder::record`],
    ///    ignoring all errors — a panic hook must never panic, and a
    ///    full disk must not mask the original failure;
    /// 3. calls the previously installed hook, so default panic
    ///    reporting (message + location on stderr) still happens.
    ///
    /// Install at most once per recorder: installing twice chains
    /// the first recorder's hook under the second, and a panic would
    /// be recorded by both. This is a process-global, one-way
    /// operation, exactly like [`std::panic::set_hook`].
    pub fn install_panic_hook(&self) {
        let recorder = self.clone();
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let message = if let Some(text) = info.payload().downcast_ref::<&str>() {
                text.to_string()
            } else if let Some(text) = info.payload().downcast_ref::<String>() {
                text.clone()
            } else {
                "non-string panic payload".to_string()
            };
            let (location_file, location_line, location_column) = match info.location() {
                Some(location) => (
                    Some(location.file().to_string()),
                    Some(location.line()),
                    Some(location.column()),
                ),
                None => (None, None, None),
            };
            let thread_name = std::thread::current()
                .name()
                .unwrap_or("<unnamed>")
                .to_string();
            let record = PanicRecord {
                message,
                thread_name,
                location_file,
                location_line,
                location_column,
                timestamp_ms: now_timestamp_ms(),
            };
            let _ = recorder.record(&record);
            previous_hook(info);
        }));
    }
}

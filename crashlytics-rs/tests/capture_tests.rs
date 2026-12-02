//! Tests for the std-only crash capture path (`capture`), the
//! handler entry point (`handler`) and the `crashpad_handler`
//! argument behaviour.
//!
//! NOTE: written under the project's write-only rule — these tests
//! are executed by GitHub Actions CI, not locally. Status at
//! delivery: UNVERIFIED — awaiting CI.

use std::fs;
use std::path::PathBuf;

use crashlytics::capture::{
    panic_minidump, panic_stream_type, record_panic, CrashRecorder, PanicRecord,
};
use crashlytics::db::{CrashpadDb, ReportState};
use crashlytics::handler::{
    crashpad_handler_main, crashpad_handler_main_from_jni,
    crashpad_handler_main_from_trampoline, jni_to_handler_argv,
    trampoline_to_handler_argv, HandlerMainOutcome,
};
use crashlytics::minidump::{self, Minidump};
use crashlytics::session::{CustomValue, SessionContext};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crashlytics-rs-capture-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn sample_session() -> SessionContext {
    let mut session = SessionContext::new();
    session.add_breadcrumb(1_000, "navigation", "opened settings");
    session.add_breadcrumb(1_001, "network", "fetch started");
    session.log(1_002, "hello log");
    session.set_custom_key("level", CustomValue::Int(7));
    session.set_user_id("user-42");
    session
}

#[test]
fn record_panic_writes_recovered_style_artifacts() {
    let root = temp_dir("direct");
    let db = CrashpadDb::create(&root).expect("create db");
    let session = sample_session();
    let mut record = PanicRecord::new("direct boom", "worker-thread", 1_700_000_000_123);
    record.location_file = Some("src/main.rs".to_string());
    record.location_line = Some(42);
    record.location_column = Some(5);

    let id = record_panic(&db, &session, &record).expect("record panic");
    assert_eq!(db.list_reports(ReportState::Pending).unwrap(), vec![id]);
    assert!(root.join("pending").join(format!("{}.dmp", id)).exists());
    assert!(root.join("pending").join(format!("{}.meta", id)).exists());

    let meta = db.read_metadata(ReportState::Pending, id).unwrap();
    assert_eq!(meta.creation_time_unix, 1_700_000_000);
    assert_eq!(
        meta.annotations.get("crash.kind").map(|s| s.as_str()),
        Some("rust_panic")
    );
    assert_eq!(
        meta.annotations.get("capture.mechanism").map(|s| s.as_str()),
        Some("panic_hook")
    );
    assert_eq!(
        meta.annotations.get("panic.message").map(|s| s.as_str()),
        Some("direct boom")
    );
    assert_eq!(
        meta.annotations.get("panic.thread").map(|s| s.as_str()),
        Some("worker-thread")
    );
    assert_eq!(
        meta.annotations.get("panic.location").map(|s| s.as_str()),
        Some("src/main.rs:42:5")
    );
    // Session context is flattened into the annotations too.
    assert_eq!(
        meta.annotations.get("level").map(|s| s.as_str()),
        Some("7")
    );
    assert_eq!(
        meta.annotations.get("user_id").map(|s| s.as_str()),
        Some("user-42")
    );

    // The dump is a valid minidump container whose streams carry the
    // panic fields and the breadcrumbs.
    let bytes = fs::read(root.join("pending").join(format!("{}.dmp", id))).unwrap();
    let dump = Minidump::parse(&bytes).expect("parse dump");
    assert_eq!(dump.timestamp_unix, 1_700_000_000);
    let exception = dump
        .stream(minidump::stream_type::EXCEPTION)
        .expect("exception stream");
    let exception_text = String::from_utf8(exception.data.clone()).unwrap();
    assert!(exception_text.contains("kind=rust_panic"), "{}", exception_text);
    assert!(exception_text.contains("message=direct boom"), "{}", exception_text);
    assert!(exception_text.contains("thread=worker-thread"), "{}", exception_text);
    assert!(
        exception_text.contains("location_file=src/main.rs"),
        "{}",
        exception_text
    );
    let crumbs = dump
        .stream(panic_stream_type::BREADCRUMBS)
        .expect("breadcrumb stream");
    let crumbs_text = String::from_utf8(crumbs.data.clone()).unwrap();
    assert!(crumbs_text.contains("breadcrumb.count=2"), "{}", crumbs_text);
    assert!(crumbs_text.contains("opened settings"), "{}", crumbs_text);
    assert!(crumbs_text.contains("fetch started"), "{}", crumbs_text);
    let session_stream = dump
        .stream(panic_stream_type::SESSION)
        .expect("session stream");
    let session_text = String::from_utf8(session_stream.data.clone()).unwrap();
    assert!(session_text.contains("user_id=user-42"), "{}", session_text);
    assert!(session_text.contains("hello log"), "{}", session_text);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn panic_minidump_escapes_newlines_in_payloads() {
    let session = SessionContext::new();
    let record = PanicRecord::new("line one\nline two", "t", 0);
    let dump = panic_minidump(&record, &session);
    let exception = dump
        .stream(minidump::stream_type::EXCEPTION)
        .expect("exception stream");
    let text = String::from_utf8(exception.data.clone()).unwrap();
    // The raw newline must not appear inside the message value: the
    // payload stays one field per line.
    assert!(text.contains("message=line one\\nline two"), "{}", text);
}

#[test]
fn panic_hook_records_crash_artifact_for_thread_panic() {
    let root = temp_dir("hook");
    let db = CrashpadDb::create(&root).expect("create db");
    let recorder = CrashRecorder::new(db);
    recorder.add_breadcrumb(5, "test", "before the fall");
    recorder.set_custom_key("origin", CustomValue::Text("hook-test".to_string()));
    recorder.install_panic_hook();

    let handle = std::thread::Builder::new()
        .name("capture-test-thread".to_string())
        .spawn(|| {
            panic!("capture test boom");
        })
        .expect("spawn thread");
    let join_result = handle.join();
    assert!(join_result.is_err());

    let db = recorder.db();
    let pending = db.list_reports(ReportState::Pending).unwrap();
    assert_eq!(pending.len(), 1, "expected exactly one crash artifact");
    let id = pending[0];
    let meta = db.read_metadata(ReportState::Pending, id).unwrap();
    assert_eq!(
        meta.annotations.get("panic.message").map(|s| s.as_str()),
        Some("capture test boom")
    );
    assert_eq!(
        meta.annotations.get("panic.thread").map(|s| s.as_str()),
        Some("capture-test-thread")
    );
    assert_eq!(
        meta.annotations.get("origin").map(|s| s.as_str()),
        Some("hook-test")
    );
    assert!(meta.annotations.contains_key("panic.location"));

    let bytes = fs::read(root.join("pending").join(format!("{}.dmp", id))).unwrap();
    let dump = Minidump::parse(&bytes).expect("parse dump");
    let crumbs = dump
        .stream(panic_stream_type::BREADCRUMBS)
        .expect("breadcrumb stream");
    let crumbs_text = String::from_utf8(crumbs.data.clone()).unwrap();
    assert!(crumbs_text.contains("before the fall"), "{}", crumbs_text);
    let exception = dump
        .stream(minidump::stream_type::EXCEPTION)
        .expect("exception stream");
    let exception_text = String::from_utf8(exception.data.clone()).unwrap();
    assert!(
        exception_text.contains("thread=capture-test-thread"),
        "{}",
        exception_text
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn handler_main_parses_options_after_program_name() {
    let outcome = crashpad_handler_main(&strings(&[
        "libcrashlytics-common.so",
        "--database=/data/db",
        "--annotation=build=123",
        "--no-rate-limit",
    ]));
    assert_eq!(outcome.exit_code(), 0);
    match outcome {
        HandlerMainOutcome::Run(args) => {
            assert_eq!(args.database.as_deref(), Some("/data/db"));
            assert_eq!(
                args.annotations,
                vec![("build".to_string(), "123".to_string())]
            );
            assert!(args.no_rate_limit);
        }
        other => panic!("expected Run, got {:?}", other),
    }
}

#[test]
fn handler_main_help_version_and_errors() {
    let help = crashpad_handler_main(&strings(&["handler", "--help"]));
    assert_eq!(help, HandlerMainOutcome::Help);
    assert_eq!(help.exit_code(), 0);

    let version = crashpad_handler_main(&strings(&["handler", "--version"]));
    assert_eq!(version, HandlerMainOutcome::Version);
    assert_eq!(version.exit_code(), 0);

    // No options at all: --database is required.
    let missing = crashpad_handler_main(&strings(&["handler"]));
    assert_eq!(missing.exit_code(), 1);
    match &missing {
        HandlerMainOutcome::Error(message) => {
            assert!(message.contains("--database is required"), "{}", message);
        }
        other => panic!("expected Error, got {:?}", other),
    }

    // Not even a program name.
    let empty = crashpad_handler_main(&[]);
    assert_eq!(empty.exit_code(), 1);

    let unknown = crashpad_handler_main(&strings(&[
        "handler",
        "--database=/data/db",
        "--bogus",
    ]));
    assert_eq!(unknown.exit_code(), 1);
}

#[test]
fn trampoline_shift_drops_program_and_forwards_library_path() {
    // argc - 1, argv + 1: the library path becomes the handler's
    // argv[0], the trampoline's own name disappears.
    let shifted = trampoline_to_handler_argv(&strings(&[
        "libcrashlytics-trampoline",
        "/data/app/libcrashlytics-common.so",
        "--database=/data/db",
    ]))
    .expect("shift");
    assert_eq!(
        shifted,
        strings(&["/data/app/libcrashlytics-common.so", "--database=/data/db"])
    );

    // argc < 2 is the trampoline's usage error.
    assert_eq!(trampoline_to_handler_argv(&strings(&["trampoline"])), None);
    let usage = crashpad_handler_main_from_trampoline(&strings(&["trampoline"]));
    assert_eq!(
        usage,
        HandlerMainOutcome::Error("usage: trampoline <path>".to_string())
    );
    assert_eq!(usage.exit_code(), 1);

    // End to end through the shift.
    let outcome = crashpad_handler_main_from_trampoline(&strings(&[
        "libcrashlytics-trampoline",
        "/data/app/libcrashlytics-common.so",
        "--database=/data/db",
    ]));
    match outcome {
        HandlerMainOutcome::Run(args) => {
            assert_eq!(args.database.as_deref(), Some("/data/db"));
        }
        other => panic!("expected Run, got {:?}", other),
    }
}

#[test]
fn jni_shift_extracts_library_path_element() {
    // Element 1 (the common-library path) is consumed by the shim
    // and NOT forwarded; the handler gets argc - 1 elements with
    // element 0 still first.
    let shifted = jni_to_handler_argv(&strings(&[
        "CrashpadMain",
        "/data/app/libcrashlytics-common.so",
        "--database=/data/db",
    ]))
    .expect("shift");
    assert_eq!(shifted, strings(&["CrashpadMain", "--database=/data/db"]));

    // No element 1: the shim's load failure.
    assert_eq!(jni_to_handler_argv(&strings(&["CrashpadMain"])), None);
    let failure = crashpad_handler_main_from_jni(&strings(&["CrashpadMain"]));
    assert_eq!(
        failure,
        HandlerMainOutcome::Error(
            "Unable to load necessary components to capture crash".to_string()
        )
    );

    let outcome = crashpad_handler_main_from_jni(&strings(&[
        "CrashpadMain",
        "/data/app/libcrashlytics-common.so",
        "--database=/data/db",
        "--write-minidump-to-log",
    ]));
    match outcome {
        HandlerMainOutcome::Run(args) => {
            assert_eq!(args.database.as_deref(), Some("/data/db"));
            assert!(args.write_minidump_to_log);
        }
        other => panic!("expected Run, got {:?}", other),
    }
}

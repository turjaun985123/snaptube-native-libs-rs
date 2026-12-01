//! Integration tests for the crashlytics-rs port.
//!
//! NOTE: written under the project's write-only rule — these tests
//! are executed by GitHub Actions CI, not locally. Status at delivery:
//! UNVERIFIED — awaiting CI.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crashlytics::api::{trampoline_plan, HandlerArgs, NativeApi, TrampolinePlan};
use crashlytics::db::{CrashpadDb, ReportMetadata, ReportState, Settings};
use crashlytics::minidump::{self, Minidump};
use crashlytics::session::{BreadcrumbBuffer, Breadcrumb, CustomValue, SessionContext};
use crashlytics::uuid::Uuid;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "crashlytics-rs-test-{}-{}",
        std::process::id(),
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn uuid_format_matches_native_pattern() {
    let id = Uuid::from_u128(0x00112233_4455_6677_8899_aabbccddeeff);
    assert_eq!(id.to_string(), "00112233-4455-6677-8899-aabbccddeeff");
    let parsed = Uuid::parse("00112233-4455-6677-8899-AABBCCDDEEFF").expect("parse");
    assert_eq!(parsed, id);
    assert!(Uuid::parse("00112233-4455-6677-8899").is_err());
    assert!(Uuid::parse("00112233445566778899aabbccddeeff").is_err());
    assert!(Uuid::parse("00112233x4455-6677-8899-aabbccddeeff").is_err());
}

#[test]
fn minidump_round_trip() {
    let mut dump = Minidump::new(1_700_000_000);
    dump.add_stream(minidump::stream_type::SYSTEM_INFO, vec![1, 2, 3, 4]);
    dump.add_stream(minidump::stream_type::EXCEPTION, vec![9u8; 24]);
    dump.add_stream(minidump::stream_type::THREAD_LIST, Vec::new());
    let bytes = dump.to_bytes();
    assert_eq!(&bytes[0..4], b"MDMP");
    let parsed = Minidump::parse(&bytes).expect("parse minidump");
    assert_eq!(parsed, dump);
    assert_eq!(
        parsed.stream(minidump::stream_type::EXCEPTION).unwrap().data,
        vec![9u8; 24]
    );
}

#[test]
fn minidump_rejects_bad_signature_and_version() {
    let dump = Minidump::new(0);
    let mut bytes = dump.to_bytes();
    bytes[0] = b'X';
    assert_eq!(
        Minidump::parse(&bytes),
        Err(minidump::MinidumpError::SignatureMismatch)
    );
    let mut bytes = dump.to_bytes();
    bytes[4] = 0;
    assert_eq!(
        Minidump::parse(&bytes),
        Err(minidump::MinidumpError::VersionMismatch)
    );
    assert_eq!(
        Minidump::parse(&[0u8; 8]),
        Err(minidump::MinidumpError::TooShort)
    );
}

#[test]
fn breadcrumb_buffer_evicts_oldest() {
    let mut buf = BreadcrumbBuffer::new(3);
    for i in 0..5 {
        buf.push(Breadcrumb {
            timestamp_ms: i,
            category: "test".to_string(),
            message: format!("m{}", i),
        });
    }
    assert_eq!(buf.len(), 3);
    let messages: Vec<&str> = buf.iter().map(|b| b.message.as_str()).collect();
    assert_eq!(messages, vec!["m2", "m3", "m4"]);
    buf.clear();
    assert!(buf.is_empty());
}

#[test]
fn session_context_keys_logs_and_user_id() {
    let mut ctx = SessionContext::new();
    ctx.set_custom_key("level", CustomValue::Int(7));
    ctx.set_custom_key("vip", CustomValue::Bool(true));
    ctx.set_custom_key("level", CustomValue::Int(8));
    ctx.set_user_id("user-42");
    ctx.log(1000, "hello");
    ctx.add_breadcrumb(1001, "nav", "opened settings");

    assert_eq!(ctx.custom_keys().len(), 2);
    assert_eq!(ctx.user_id(), Some("user-42"));
    let annotations = ctx.to_annotations();
    assert_eq!(annotations.get("level").map(|s| s.as_str()), Some("8"));
    assert_eq!(annotations.get("vip").map(|s| s.as_str()), Some("true"));
    assert_eq!(annotations.get("user_id").map(|s| s.as_str()), Some("user-42"));
    let logs: Vec<&(i64, String)> = ctx.logs().collect();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].1, "hello");
    assert_eq!(ctx.breadcrumbs().len(), 1);

    ctx.set_user_id("");
    assert_eq!(ctx.user_id(), None);
    assert!(ctx.remove_custom_key("vip"));
    assert!(!ctx.remove_custom_key("vip"));
}

#[test]
fn native_api_facade_lifecycle() {
    let mut api = NativeApi::new();
    // Uninitialized calls no-op, like the native null checks.
    assert!(!api.set("k", CustomValue::Text("v".to_string())));
    assert!(!api.log(0, "x"));
    assert!(!api.set_user_id("u"));

    // nativeInit needs at least the three strings JNI_Init reads.
    assert!(!api.native_init(&["only-one".to_string()]));
    let args = vec!["a".to_string(), "b".to_string(), "c".to_string()];
    assert!(api.native_init(&args));
    assert!(api.is_initialized());
    assert!(!api.native_init(&args));

    assert!(api.set("k", CustomValue::Text("v".to_string())));
    assert!(api.log(5, "line"));
    assert!(api.set_user_id("u1"));
    assert_eq!(api.context().unwrap().user_id(), Some("u1"));

    api.dispose();
    assert!(!api.is_initialized());
    assert!(!api.log(0, "x"));
}

#[test]
fn trampoline_plan_matches_native_main() {
    // argc < 2 -> usage error.
    let plan = trampoline_plan(&["trampoline".to_string()]);
    assert_eq!(
        plan,
        TrampolinePlan::Usage {
            program: "trampoline".to_string()
        }
    );
    // Otherwise forward argv[1..] to CrashpadHandlerMain.
    let args = vec![
        "trampoline".to_string(),
        "/data/app/libcrashlytics-common.so".to_string(),
        "--database=/data/db".to_string(),
    ];
    let plan = trampoline_plan(&args);
    assert_eq!(
        plan,
        TrampolinePlan::Forward {
            handler_library: "/data/app/libcrashlytics-common.so".to_string(),
            forwarded_args: vec![
                "/data/app/libcrashlytics-common.so".to_string(),
                "--database=/data/db".to_string(),
            ],
        }
    );
}

#[test]
fn handler_args_parse_help_surface() {
    let args: Vec<String> = [
        "--database=/data/crashpad-db",
        "--url=https://example.invalid/upload",
        "--annotation=build=123",
        "--annotation",
        "flavor=free",
        "--attachment=/data/app/files/extra.log",
        "--initial-client-fd=7",
        "--no-upload-gzip",
        "--monitor-self",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let parsed = HandlerArgs::parse(&args).expect("parse handler args");
    assert_eq!(parsed.database.as_deref(), Some("/data/crashpad-db"));
    assert_eq!(parsed.url.as_deref(), Some("https://example.invalid/upload"));
    assert_eq!(
        parsed.annotations,
        vec![
            ("build".to_string(), "123".to_string()),
            ("flavor".to_string(), "free".to_string()),
        ]
    );
    assert_eq!(parsed.attachments, vec!["/data/app/files/extra.log".to_string()]);
    assert_eq!(parsed.initial_client_fd, Some(7));
    assert!(parsed.no_upload_gzip);
    assert!(parsed.monitor_self);
}

#[test]
fn handler_args_require_database() {
    let args: Vec<String> = vec!["--no-rate-limit".to_string()];
    let err = HandlerArgs::parse(&args).expect_err("must fail without --database");
    assert!(err.contains("--database is required"), "got: {}", err);
    let args: Vec<String> = vec!["--bogus".to_string()];
    assert!(HandlerArgs::parse(&args).is_err());
    let args: Vec<String> = vec![
        "--database=/tmp/db".to_string(),
        "--annotation=noequals".to_string(),
    ];
    assert!(HandlerArgs::parse(&args).is_err());
}

#[test]
fn metadata_text_round_trip() {
    let id = Uuid::from_u128(42);
    let mut meta = ReportMetadata::new(id, 1_700_000_123);
    let mut annotations = BTreeMap::new();
    annotations.insert("os".to_string(), "android 14".to_string());
    annotations.insert("note".to_string(), "100% sure\nreally".to_string());
    meta.annotations = annotations;
    meta.attachments = vec!["log.txt".to_string()];
    let text = meta.to_text();
    let parsed = ReportMetadata::parse(id, &text).expect("parse metadata");
    assert_eq!(parsed, meta);
}

#[test]
fn settings_text_round_trip() {
    let settings = Settings {
        uploads_enabled: true,
    };
    let parsed = Settings::parse(&settings.to_text()).expect("parse settings");
    assert_eq!(parsed, settings);
    assert!(Settings::parse("uploads_enabled=maybe\n").is_err());
}

#[test]
fn crashpad_db_full_lifecycle() {
    let root = temp_dir("lifecycle");
    let db = CrashpadDb::create(&root).expect("create db");
    // Layout as evidenced.
    assert!(root.join("settings.dat").exists());
    assert!(root.join("pending").is_dir());
    assert!(root.join("completed").is_dir());
    assert!(root.join("attachments").is_dir());
    assert!(!db.read_settings().unwrap().uploads_enabled);
    db.write_settings(&Settings {
        uploads_enabled: true,
    })
    .unwrap();
    assert!(db.read_settings().unwrap().uploads_enabled);

    let id = Uuid::from_u128(7);
    let mut meta = ReportMetadata::new(id, 1_700_000_000);
    meta.annotations
        .insert("user_id".to_string(), "u1".to_string());
    db.prepare_report(&meta).unwrap();
    assert!(db.list_reports(ReportState::Pending).unwrap().is_empty());

    let mut dump = Minidump::new(1_700_000_000);
    dump.add_stream(minidump::stream_type::SYSTEM_INFO, vec![0u8; 8]);
    db.write_dump(id, &dump.to_bytes()).unwrap();
    db.finish_report(id).unwrap();
    assert_eq!(db.list_reports(ReportState::Pending).unwrap(), vec![id]);
    assert_eq!(
        db.read_metadata(ReportState::Pending, id).unwrap(),
        meta
    );

    db.complete_report(id).unwrap();
    assert!(db.list_reports(ReportState::Pending).unwrap().is_empty());
    assert_eq!(db.list_reports(ReportState::Completed).unwrap(), vec![id]);
    assert!(root
        .join("completed")
        .join(format!("{}.dmp", id))
        .exists());

    assert!(db.remove_report(ReportState::Completed, id).unwrap());
    assert!(db.list_reports(ReportState::Completed).unwrap().is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn crashpad_db_prune_keeps_newest() {
    let root = temp_dir("prune");
    let db = CrashpadDb::create(&root).expect("create db");
    for n in 0..4u128 {
        let id = Uuid::from_u128(100 + n);
        let meta = ReportMetadata::new(id, 1_700_000_000 + n as i64);
        db.prepare_report(&meta).unwrap();
        db.write_dump(id, &Minidump::new(0).to_bytes()).unwrap();
        db.complete_report(id).unwrap();
    }
    assert_eq!(db.list_reports(ReportState::Completed).unwrap().len(), 4);
    let removed = db.prune_completed(2).unwrap();
    assert_eq!(removed, 2);
    let remaining = db.list_reports(ReportState::Completed).unwrap();
    assert_eq!(
        remaining,
        vec![Uuid::from_u128(102), Uuid::from_u128(103)]
    );
    let _ = fs::remove_dir_all(&root);
}

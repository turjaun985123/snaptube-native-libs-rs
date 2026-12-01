//! Integration tests for the public API surface, exercising the two
//! libraries' recovered workflows end to end (as bookkeeping).
//!
//! NOTE: written under the project's write-only rule — these tests are
//! executed by GitHub Actions CI, not locally. Verification status:
//! UNVERIFIED — awaiting CI.

use matrix_hook::engine::HookStatus;
use matrix_hook::{
    CallbackSig, HookDescriptor, HookEngine, HookError, IgnoreRule, InitOutcome, InstallOutcome,
    PthreadHook, RefreshOutcome, Replacement, ShrinkDecision, SoLoadMonitor, DEFAULT_GROUP,
    HOOKED_SYMBOL, PTHREAD_HOOK_GROUP, RESOLVED_ORIGINALS, TARGET_LIBRARY, XHOOK_VERSION,
};

#[test]
fn version_and_identity_constants() {
    assert_eq!(XHOOK_VERSION, "1.1.12");
    assert_eq!(HOOKED_SYMBOL, "pthread_create");
    assert_eq!(TARGET_LIBRARY, "libc.so");
    assert_eq!(RESOLVED_ORIGINALS.len(), 4);
    assert_eq!(PTHREAD_HOOK_GROUP, 4);
    assert_eq!(DEFAULT_GROUP, 0);
}

#[test]
fn full_hookmanager_workflow() {
    let mut engine = HookEngine::new();

    // Phase 1: pre-hook initialization installs the SO-load monitor.
    assert_eq!(engine.do_pre_hook_initialize(), InitOutcome::Done);
    engine
        .so_load_monitor_mut()
        .add_callback("matrix_on_so_loaded");
    assert_eq!(
        engine.so_load_monitor_mut().on_so_loaded("/data/app/libapp.so"),
        vec!["matrix_on_so_loaded".to_string()]
    );

    // A client registers a hook in the default group.
    engine
        .register(HookDescriptor::new(
            ".*/.*\\.so$",
            "open",
            Replacement::new(7, "open_replacement", CallbackSig::Generic),
        ))
        .unwrap();
    assert_eq!(engine.pending_count(), 1);

    // Phase 2: final initialization applies pending hooks.
    assert_eq!(engine.do_final_initialize(false), Ok(InitOutcome::Done));
    assert_eq!(engine.applied_count(), 1);
    assert_eq!(
        engine.registrations()[0].status,
        HookStatus::Applied
    );
    // enable_debug=false in final init => sigsegv protection on
    // (the binary passes the argument's negation).
    assert!(!engine.is_debug_enabled());
    assert!(engine.is_sigsegv_protection_enabled());
}

#[test]
fn pthread_hook_full_workflow() {
    let mut engine = HookEngine::new();
    let mut hook = PthreadHook::new();

    // Logger JNI forwards to the common library's switch.
    PthreadHook::enable_logger(&mut engine, true);
    assert!(engine.is_logger_enabled());

    // Install before enabling shrink: ignored, but ignores registered.
    assert_eq!(
        hook.install_hooks(&mut engine, false),
        Ok(InstallOutcome::Ignored)
    );
    assert!(engine.registrations().is_empty());
    assert!(!engine.ignores().is_empty());

    // Custom ignored-creator patterns, then enable + install.
    hook.set_ignored_creator_so_patterns(Some(vec![
        ".*libmyengine\\.so$".to_string(),
    ]))
    .unwrap();
    hook.set_thread_stack_shrink_enabled(true);
    assert_eq!(
        hook.install_hooks(&mut engine, true),
        Ok(InstallOutcome::Installed)
    );
    assert_eq!(engine.applied_count(), 1);
    assert_eq!(hook.originals_resolved(), [true, true, true, true]);

    // A thread created by the custom-ignored SO is left alone...
    let d = hook.record_pthread_create(
        Some("/data/app/libmyengine.so"),
        1024 * 1024,
        1024 * 1024,
        16 * 1024,
    );
    assert!(matches!(d, ShrinkDecision::IgnoredCreator { .. }));

    // ...and a normal creator at the default size is halved.
    let d = hook.record_pthread_create(
        Some("/data/app/libapp.so"),
        1024 * 1024,
        1024 * 1024,
        16 * 1024,
    );
    assert_eq!(
        d,
        ShrinkDecision::Shrink {
            from: 1024 * 1024,
            to: 512 * 1024
        }
    );
    assert_eq!(hook.stats().creates_seen, 2);
    assert_eq!(hook.stats().creates_shrunk, 1);
}

#[test]
fn invalid_inputs_are_rejected() {
    let mut engine = HookEngine::new();
    // Empty regex (native: "pathname is empty").
    let bad = HookDescriptor::new(
        "",
        "open",
        Replacement::new(1, "r", CallbackSig::Generic),
    );
    assert!(matches!(engine.register(bad), Err(HookError::BadPattern(_))));
    // Dangling escape (native: regcomp failure).
    let bad = HookDescriptor::new(
        "abc\\",
        "open",
        Replacement::new(1, "r", CallbackSig::Generic),
    );
    assert!(matches!(engine.register(bad), Err(HookError::BadPattern(_))));
    // Ignore with an empty per-symbol name.
    let rule = IgnoreRule::new(".*\\.so$").for_symbol("");
    assert!(matches!(engine.ignore(rule), Err(HookError::EmptySymbol)));
}

#[test]
fn blocked_refresh_and_clear() {
    let mut engine = HookEngine::new();
    engine
        .register(HookDescriptor::grouped(
            PTHREAD_HOOK_GROUP,
            ".*/.*\\.so$",
            "read",
            Replacement::new(2, "read_replacement", CallbackSig::Generic),
        ))
        .unwrap();
    engine.block_refresh();
    assert_eq!(engine.refresh(), RefreshOutcome::Blocked(1));
    engine.unblock_refresh();
    assert_eq!(engine.refresh(), RefreshOutcome::Applied(1));
    engine.clear();
    assert!(engine.registrations().is_empty());
    assert_eq!(engine.refresh(), RefreshOutcome::Applied(0));
}

#[test]
fn so_load_monitor_standalone() {
    let mut monitor = SoLoadMonitor::new();
    monitor.add_callback("cb");
    assert!(monitor.on_so_loaded("/data/app/libx.so").is_empty());
    monitor.install();
    assert_eq!(
        monitor.on_so_loaded("/data/app/libx.so"),
        vec!["cb".to_string()]
    );
    // Monitor ignores its own family of libraries.
    assert!(monitor.on_so_loaded("/data/app/libmatrix-traffic.so").is_empty());
}

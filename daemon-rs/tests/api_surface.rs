//! Integration tests for the daemon-rs API model.
//!
//! These tests exercise only the safe, pure model (parameter
//! handling, string/number helpers, plan builders). They are written
//! to be run by CI (`cargo test`); nothing here performs any
//! process, file-lock, or /proc operation.

use daemon::{
    am_startservice_argv, api20_child_argv, api20_parent_watch, atoi, event_ends_wait,
    find_pid_by_name, lock_retry_plan, observer_signal_action, parse_inotify_event,
    scanset_name_prefix, sdk_version_from_property, service_component, str_stitching,
    zombie_victims, DaemonRequest20, DaemonRequest21, InotifyEvent, LockPlan,
    ObserverSignalAction, ParamError, PipeFds, ProcEntry, Variant, INOTIFY_DEAD_MASK,
    LOCK_TOTAL_ATTEMPTS, ZOMBIE_KILL_SIGNAL, ZOMBIE_PROCESS_NAME,
};

fn entry(dir_name: &str, cmdline: Option<&str>) -> ProcEntry {
    ProcEntry {
        dir_name: dir_name.to_string(),
        cmdline: cmdline.map(|s| s.to_string()),
    }
}

// --- variant identity -------------------------------------------------------

#[test]
fn variants_have_distinct_jni_surface() {
    assert_eq!(Variant::Api20.library_name(), "daemon_api20");
    assert_eq!(Variant::Api21.library_name(), "daemon_api21");
    assert_eq!(Variant::Api20.soname(), "libdaemon_api20.so");
    assert_eq!(Variant::Api21.soname(), "libdaemon_api21.so");
    assert_ne!(Variant::Api20.jni_symbol(), Variant::Api21.jni_symbol());
    assert!(Variant::Api20.jni_symbol().contains("NativeDaemonAPI20"));
    assert!(Variant::Api21.jni_symbol().contains("NativeDaemonAPI21"));
    assert_eq!(
        Variant::Api20.do_daemon_descriptor(),
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
    );
    assert_eq!(
        Variant::Api21.do_daemon_descriptor(),
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V"
    );
}

#[test]
fn null_message_differs_between_variants() {
    // One of the few literal string differences between the builds.
    assert_eq!(
        Variant::Api20.null_params_message(),
        "native doDaemon parameters cannot be NULL !"
    );
    assert_eq!(
        Variant::Api21.null_params_message(),
        "parameters cannot be NULL !"
    );
}

// --- shared helpers ---------------------------------------------------------

#[test]
fn stitching_and_component() {
    assert_eq!(
        str_stitching("com.example", "/", "com.example.KeeperService"),
        "com.example/com.example.KeeperService"
    );
    assert_eq!(service_component("pkg", "Svc"), "pkg/Svc");
    assert_eq!(str_stitching("", "", ""), "");
}

#[test]
fn sdk_property_parsing_uses_atoi() {
    assert_eq!(sdk_version_from_property("21"), 21);
    assert_eq!(sdk_version_from_property("16"), 16);
    assert_eq!(sdk_version_from_property(""), 0);
    assert_eq!(atoi(" 28 "), 28);
    assert_eq!(atoi("x28"), 0);
}

#[test]
fn am_argv_user_flag_threshold() {
    // SDK > 16: --user 0 form.
    assert_eq!(
        am_startservice_argv(21, "pkg/Svc"),
        vec!["am", "startservice", "--user", "0", "-n", "pkg/Svc"]
    );
    // SDK == 0 (property missing/unparseable): also --user 0 form.
    assert_eq!(
        am_startservice_argv(0, "pkg/Svc"),
        vec!["am", "startservice", "--user", "0", "-n", "pkg/Svc"]
    );
    // SDK 1..=16: plain form.
    assert_eq!(
        am_startservice_argv(16, "pkg/Svc"),
        vec!["am", "startservice", "-n", "pkg/Svc"]
    );
    assert_eq!(
        am_startservice_argv(1, "pkg/Svc"),
        vec!["am", "startservice", "-n", "pkg/Svc"]
    );
    // Boundary: 17 is the first --user level above 16.
    assert!(am_startservice_argv(17, "c").contains(&"--user".to_string()));
}

// --- api20 parameter handling ----------------------------------------------

#[test]
fn api20_rejects_each_null_in_order() {
    assert_eq!(
        DaemonRequest20::from_jni_args(None, Some("s"), Some("e")),
        Err(ParamError::NullArgument {
            variant: Variant::Api20,
            index: 0
        })
    );
    assert_eq!(
        DaemonRequest20::from_jni_args(Some("p"), None, Some("e")),
        Err(ParamError::NullArgument {
            variant: Variant::Api20,
            index: 1
        })
    );
    assert_eq!(
        DaemonRequest20::from_jni_args(Some("p"), Some("s"), None),
        Err(ParamError::NullArgument {
            variant: Variant::Api20,
            index: 2
        })
    );
    // First null wins, like the native short-circuit checks.
    assert_eq!(
        DaemonRequest20::from_jni_args(None, None, None),
        Err(ParamError::NullArgument {
            variant: Variant::Api20,
            index: 0
        })
    );
}

#[test]
fn api20_accepts_empty_strings() {
    // The native code checks only for NULL, never for emptiness.
    let req = DaemonRequest20::from_jni_args(Some(""), Some(""), Some("")).unwrap();
    assert_eq!(req.process_arg, "");
}

#[test]
fn api20_child_argv_is_exact() {
    let req = DaemonRequest20::from_jni_args(
        Some("com.example:daemon"),
        Some("com.example.KeeperService"),
        Some("/data/app/mars_d"),
    )
    .unwrap();
    let fds = PipeFds {
        pipe1: (3, 4),
        pipe2: (5, 6),
    };
    assert_eq!(
        api20_child_argv(&req, fds),
        vec![
            "mars_d",
            "-p",
            "com.example:daemon",
            "-s",
            "com.example.KeeperService",
            "-p1r",
            "3",
            "-p1w",
            "4",
            "-p2r",
            "5",
            "-p2w",
            "6"
        ]
    );
    assert_eq!(req.daemon_executable, "/data/app/mars_d");
    assert_eq!(ZOMBIE_PROCESS_NAME, "mars_d");
}

#[test]
fn api20_parent_watch_plan() {
    let fds = PipeFds {
        pipe1: (10, 11),
        pipe2: (12, 13),
    };
    let watch = api20_parent_watch(fds);
    assert_eq!(watch.close_fds, [11, 12]);
    assert_eq!(watch.watch_fd, 10);
    assert_eq!(watch.read_capacity, 100);
}

// --- api20 /proc logic -------------------------------------------------------

#[test]
fn scanset_prefix_stops_at_first_dash() {
    assert_eq!(scanset_name_prefix("mars_d"), Some("mars_d"));
    assert_eq!(scanset_name_prefix("mars_d-extra"), Some("mars_d"));
    assert_eq!(scanset_name_prefix("-leading"), None);
    assert_eq!(scanset_name_prefix(""), None);
}

#[test]
fn find_pid_by_name_matches_native_rules() {
    let entries = vec![
        entry(".", Some("mars_d")),
        entry("..", Some("mars_d")),
        entry("self", Some("mars_d")),
        entry("123", Some("mars_d")),
        entry("456", Some("mars_d-2")),
        entry("789", Some("other")),
        entry("42", None),
        entry("1000", Some("mars_d")),
    ];
    assert_eq!(find_pid_by_name(&entries, "mars_d"), vec![123, 456, 1000]);
    assert_eq!(find_pid_by_name(&entries, "other"), vec![789]);
    assert!(find_pid_by_name(&entries, "missing").is_empty());
}

#[test]
fn zombie_victims_filters_self_parent_and_low_pids() {
    assert_eq!(zombie_victims(&[0, 1, 2, 100, 200, 300], 100, 200), vec![2, 300]);
    assert!(zombie_victims(&[100], 100, 1).is_empty());
    assert_eq!(ZOMBIE_KILL_SIGNAL, 15);
}

// --- api21 parameter handling + lock plan -----------------------------------

#[test]
fn api21_rejects_each_null_in_order() {
    let base: [Option<&str>; 4] = [Some("a"), Some("b"), Some("c"), Some("d")];
    for i in 0..4 {
        let mut args = base;
        args[i] = None;
        assert_eq!(
            DaemonRequest21::from_jni_args(args[0], args[1], args[2], args[3]),
            Err(ParamError::NullArgument {
                variant: Variant::Api21,
                index: i
            })
        );
    }
    let ok = DaemonRequest21::from_jni_args(base[0], base[1], base[2], base[3]).unwrap();
    assert_eq!(ok.own_lock_file, "a");
    assert_eq!(ok.peer_lock_file, "b");
    assert_eq!(ok.own_indicator_file, "c");
    assert_eq!(ok.peer_indicator_file, "d");
}

#[test]
fn lock_plan_acquires_immediately() {
    assert_eq!(
        lock_retry_plan(&[true]),
        LockPlan::Acquired {
            attempt: 1,
            slept_micros: 0
        }
    );
}

#[test]
fn lock_plan_acquires_after_retries() {
    assert_eq!(
        lock_retry_plan(&[false, true]),
        LockPlan::Acquired {
            attempt: 2,
            slept_micros: 10_000
        }
    );
    assert_eq!(
        lock_retry_plan(&[false, false, true]),
        LockPlan::Acquired {
            attempt: 3,
            slept_micros: 20_000
        }
    );
}

#[test]
fn lock_plan_gives_up_after_three_failures() {
    assert_eq!(LOCK_TOTAL_ATTEMPTS, 3);
    assert_eq!(
        lock_retry_plan(&[false, false, false]),
        LockPlan::GaveUp {
            attempts: 3,
            slept_micros: 30_000
        }
    );
    // Extra results are never consumed past the give-up point.
    assert_eq!(
        lock_retry_plan(&[false, false, false, true]),
        LockPlan::GaveUp {
            attempts: 3,
            slept_micros: 30_000
        }
    );
}

#[test]
fn lock_plan_out_of_results() {
    assert_eq!(
        lock_retry_plan(&[false]),
        LockPlan::OutOfResults { attempts: 1 }
    );
    assert_eq!(lock_retry_plan(&[]), LockPlan::OutOfResults { attempts: 0 });
}

// --- api21 observer / inotify ------------------------------------------------

#[test]
fn observer_signal_uses_low_byte_only() {
    assert_eq!(
        observer_signal_action(1),
        ObserverSignalAction::RemoveNow
    );
    assert_eq!(
        observer_signal_action(0),
        ObserverSignalAction::WaitUntilExistsThenRemove
    );
    // High bits are ignored by the native `tst w0, #0xff`.
    assert_eq!(
        observer_signal_action(0x100),
        ObserverSignalAction::WaitUntilExistsThenRemove
    );
    assert_eq!(
        observer_signal_action(0x1ff),
        ObserverSignalAction::RemoveNow
    );
    // Negative values: -1 has low byte 0xff.
    assert_eq!(
        observer_signal_action(-1),
        ObserverSignalAction::RemoveNow
    );
}

#[test]
fn inotify_event_decoding() {
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&7i32.to_le_bytes());
    bytes[4..8].copy_from_slice(&INOTIFY_DEAD_MASK.to_le_bytes());
    bytes[8..12].copy_from_slice(&99u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0u32.to_le_bytes());
    let event = parse_inotify_event(&bytes).unwrap();
    assert_eq!(
        event,
        InotifyEvent {
            wd: 7,
            mask: 4,
            cookie: 99,
            len: 0
        }
    );
    assert!(event_ends_wait(&event));

    let mut other = bytes;
    other[4..8].copy_from_slice(&0x100u32.to_le_bytes());
    let event2 = parse_inotify_event(&other).unwrap();
    assert!(!event_ends_wait(&event2));

    assert_eq!(parse_inotify_event(&bytes[..15]), None);
    assert_eq!(parse_inotify_event(&[]), None);
}

#[test]
fn error_display_names_variant_and_message() {
    let err = ParamError::NullArgument {
        variant: Variant::Api20,
        index: 2,
    };
    let text = err.to_string();
    assert!(text.contains("api20"));
    assert!(text.contains("native doDaemon parameters cannot be NULL !"));
}

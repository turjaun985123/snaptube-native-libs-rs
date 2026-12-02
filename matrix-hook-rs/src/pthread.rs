//! [`PthreadHook`]: the bookkeeping model of
//! `libmatrix-pthreadhook.so` (13,912 bytes, exactly four exports — all
//! JNI entries of `com.tencent.matrix.hook.pthread.PthreadHook`).
//!
//! What the binary does, as recovered (see the crate README for the
//! full evidence):
//!
//! * It links `libmatrix-hookcommon.so` and imports 12 of its symbols:
//!   the logging pair, `matrix::PauseLoadSo` / `matrix::ResumeLoadSo`,
//!   and the xHook calls `xhook_block_refresh`,
//!   `xhook_unblock_refresh`, `xhook_enable_debug`,
//!   `xhook_enable_sigsegv_protection`, `xhook_refresh`,
//!   `xhook_grouped_register`, `xhook_grouped_ignore`, and
//!   `xhook_export_symtable_hook`. It does **not** import the plain
//!   `xhook_register`.
//! * `installHooksNative(jboolean)` first registers the default
//!   creator-SO ignore patterns (`.rodata` list, shared with the
//!   SO-load monitor) via `xhook_grouped_ignore(4, pattern, NULL)` —
//!   one call per pattern — then tail-calls the internal install
//!   routine with the boolean, which becomes the argument of
//!   `xhook_enable_debug(...)`.
//! * The internal install routine (@ `0x1490`):
//!   1. logs `[+] Calling InstallHooks, sThreadStackShinkEnabled: %d`;
//!      if the shrink flag is **off**, logs
//!      `[*] InstallHooks was ignored.` and returns — nothing is hooked;
//!   2. lazily resolves the four originals from `libc.so` with
//!      `dlopen("libc.so", RTLD_LAZY)` + `dlsym`, caching them in
//!      globals: `pthread_create`, `pthread_setname_np`,
//!      `pthread_detach`, `pthread_join`;
//!   3. `matrix::PauseLoadSo()`, `xhook_block_refresh()`;
//!   4. `xhook_export_symtable_hook("libc.so", "pthread_create", repl,
//!      NULL)` and `xhook_grouped_register(4, ".*/.*\\.so$",
//!      "pthread_create", repl, NULL)` — **`pthread_create` is the only
//!      hooked symbol**;
//!   5. `xhook_enable_debug(arg)`,
//!      `xhook_enable_sigsegv_protection(0)`, `xhook_refresh(0)`,
//!      `xhook_unblock_refresh()`, `matrix::ResumeLoadSo()`.
//! * The replacement `pthread_create` (@ `0x1371`, Thumb) identifies
//!   its caller with `dladdr(return_address)` (logging
//!   `%d >> Fail to get caller info.` on failure), copies the caller's
//!   attr or `pthread_attr_init`s a fresh one, and — only when the
//!   caller is known **and** shrink is enabled — runs the
//!   stack-shrink adjustment (internal helper @ `0x1018`, log tag
//!   `Matrix.ThreadStackShinker` [sic]) before calling the original
//!   `pthread_create` through the cached pointer.
//! * The shrink adjustment's decision chain, verbatim from its log
//!   strings (REA/Ghidra re-audit 2026-12-02, helper @ `0x1018`):
//!   0. the attr is NULL → `attr is null, skip adjusting.`
//!   1. creator SO ends with the hardcoded suffix `/libhwui.so` →
//!      `Inside libhwui.so, skip adjusting.` (checked **before** the
//!      pattern loop; it is not a regex pattern)
//!   2. creator SO matches an ignored-creator pattern →
//!      `Thread in %s was ignored according to ignored creator so patterns.`
//!   3. `pthread_attr_getstacksize` fails →
//!      `Fail to call pthread_attr_getstacksize, ret: %d`
//!   4. stack size is neither the default native stack size nor the
//!      extra accepted constant `0x104000` →
//!      `Stack size is not equal to default native stack size (%u != %u), give up adjusting.`
//!      (The default itself is lazily measured from a fresh attr,
//!      with hardcoded fallback `0xfc000` if that reads 0 — see
//!      [`resolve_default_stack_size`].)
//!   5. `size >> 14 == 0` (the binary's hardcoded too-small test;
//!      the value its log passes as `PTHREAD_STACK_MIN` is `0x2000`
//!      = 8192, *not* bionic's 16384) →
//!      `Stack size is too small to reduce (%u / 2 < %u (PTHREAD_STACK_MIN)), give up adjusting.`
//!   6. otherwise halve it (`size >> 1`) with
//!      `pthread_attr_setstacksize` →
//!      `Succesfully shrink thread stack size from %u to %u.` [sic]
//!
//! This module models all of that as data and pure decisions. It
//! creates no threads and patches nothing.

use crate::engine::HookEngine;
use crate::hook::{
    CallbackSig, ExportTableHook, HookDescriptor, HookError, IgnoreRule, Replacement,
    PTHREAD_HOOK_GROUP,
};
use crate::pattern;

/// The one and only symbol the pthread library hooks.
pub const HOOKED_SYMBOL: &str = "pthread_create";

/// The library whose export table is hooked, and from which the
/// originals are `dlsym`-resolved.
pub const TARGET_LIBRARY: &str = "libc.so";

/// The pathname regex the `pthread_create` hook is registered with.
pub const HOOK_PATHNAME_REGEX: &str = ".*/.*\\.so$";

/// The originals the install routine resolves from `libc.so` and
/// caches, in the order it resolves them.
pub const RESOLVED_ORIGINALS: [&str; 4] = [
    "pthread_create",
    "pthread_setname_np",
    "pthread_detach",
    "pthread_join",
];

/// The default creator-SO ignore patterns, registered by
/// `installHooksNative` before anything else. Verbatim from
/// `libmatrix-pthreadhook.so` `.rodata` (the same list the common
/// library's SO-load monitor uses, minus its linker entries).
pub const DEFAULT_IGNORED_CREATOR_PATTERNS: [&str; 20] = [
    ".*libwechatbacktrace\\.so$",
    ".*libtrace-canary\\.so$",
    ".*libwechatcrash\\.so$",
    ".*libmemguard\\.so$",
    ".*libmemmisc\\.so$",
    ".*liblog\\.so$",
    ".*libc\\.so$",
    ".*libm\\.so$",
    ".*libc\\+\\+\\.so$",
    ".*libc\\+\\+_shared\\.so$",
    // Binary `.rodata` bytes are `.*libstdc\+\+.so\.so$`: the dot
    // before the first `so` is UNESCAPED (REA audit NEW-3). It still
    // matches the literal `.` in `libstdc++.so.so`.
    ".*libstdc\\+\\+.so\\.so$",
    ".*libstlport_shared\\.so$",
    ".*/libwebviewchromium_loader\\.so$",
    ".*/libmatrix-hookcommon\\.so$",
    ".*/libmatrix-memoryhook\\.so$",
    ".*/libmatrix-pthreadhook\\.so$",
    ".*/libmatrix-opengl-leak\\.so$",
    ".*/libmatrix-memguard\\.so$",
    ".*/libTcpOptimizer\\.mobiledata\\.samsung\\.so$",
    ".*/libmatrix-traffic\\.so$",
];

/// The extra stack size the shrink helper's size gate accepts in
/// addition to the default: `size == default || size == 0x104000`
/// (1,064,960). REA audit REFUTED-1.
pub const ALT_ACCEPTED_STACK_SIZE: usize = 0x104000;

/// Hardcoded fallback for the default stack size: if the lazily
/// measured fresh-attr size reads 0, the binary uses `0xfc000`
/// (1,032,192). REA audit REFUTED-1.
pub const FALLBACK_DEFAULT_STACK_SIZE: usize = 0xfc000;

/// The value the shrink helper's too-small log passes as
/// `PTHREAD_STACK_MIN`: `0x2000` = 8192 (hardcoded in the binary —
/// *not* bionic's commonly cited 16384). REA audit REFUTED-2.
pub const LOGGED_PTHREAD_STACK_MIN: usize = 0x2000;

/// Shift of the binary's hardcoded too-small test: shrinking
/// proceeds only when `size >> 14 != 0`, i.e. `size >= 16384`.
/// REA audit REFUTED-2.
pub const TOO_SMALL_SHIFT: u32 = 14;

/// Smallest stack size the binary will shrink (`1 << 14` = 16384),
/// implied by [`TOO_SMALL_SHIFT`]. Note this is *not* the value the
/// too-small log prints (that is [`LOGGED_PTHREAD_STACK_MIN`]).
pub const MIN_SHRINKABLE_STACK_SIZE: usize = 1 << TOO_SMALL_SHIFT;

/// Hardcoded creator suffix the shrink helper skips on, checked
/// before the ignored-pattern loop: `ends_with("/libhwui.so")` →
/// `Inside libhwui.so, skip adjusting.` REA audit NEW-2.
pub const HWUI_CREATOR_SUFFIX: &str = "/libhwui.so";

/// Model the binary's lazy default-stack-size measurement: the
/// cached default is measured once from a fresh attr's
/// `pthread_attr_getstacksize`, and if that reads 0 the hardcoded
/// [`FALLBACK_DEFAULT_STACK_SIZE`] (`0xfc000`) is used instead.
pub fn resolve_default_stack_size(measured_fresh_attr_size: usize) -> usize {
    if measured_fresh_attr_size == 0 {
        FALLBACK_DEFAULT_STACK_SIZE
    } else {
        measured_fresh_attr_size
    }
}

/// The replacement `pthread_create`, as data.
pub fn pthread_create_replacement() -> Replacement {
    Replacement::new(1, "matrix_pthread_create_replacement", CallbackSig::PthreadCreate)
}

/// Install lifecycle of the pthread hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallState {
    /// `install_hooks` has not been called.
    NotInstalled,
    /// Install ran with shrink disabled: the native
    /// `[*] InstallHooks was ignored.` path — nothing was registered.
    Ignored,
    /// The `pthread_create` hook is registered with the engine.
    Installed,
}

/// The outcome of [`PthreadHook::install_hooks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOutcome {
    Installed,
    Ignored,
    AlreadyInstalled,
}

/// The stack-shrink decision for one `pthread_create` call — the pure
/// form of the native adjustment helper's branch chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShrinkDecision {
    /// Shrink is disabled; the call goes through untouched.
    Disabled,
    /// `dladdr` could not identify the creating SO.
    UnknownCreator,
    /// The attr passed to the shrink helper is NULL:
    /// `attr is null, skip adjusting.` (REA audit NEW-1 — the
    /// helper's first branch.)
    NullAttr,
    /// The creating SO ends with the hardcoded `/libhwui.so` suffix:
    /// `Inside libhwui.so, skip adjusting.` (REA audit NEW-2 —
    /// checked before the ignored-pattern loop.)
    HwuiCreator { creator_so: String },
    /// The creating SO matches an ignored-creator pattern.
    IgnoredCreator { creator_so: String },
    /// The requested stack size is neither the default native stack
    /// size nor [`ALT_ACCEPTED_STACK_SIZE`] (`0x104000`).
    NotDefaultSize { requested: usize, default: usize },
    /// The binary's too-small gate failed: `size >> 14 == 0`.
    /// `stack_min` is the value the native log passes as
    /// `PTHREAD_STACK_MIN` ([`LOGGED_PTHREAD_STACK_MIN`] = 8192),
    /// kept for parity with that log line.
    TooSmallToHalve { requested: usize, stack_min: usize },
    /// Shrink the stack from `from` to `to` (= `from >> 1`).
    Shrink { from: usize, to: usize },
}

/// The pure shrink decision, in the native branch order.
///
/// `creator_so` is `None` when the caller could not be identified
/// (the `dladdr` failure path). `attr_present` is `false` when the
/// attr handed to the shrink helper is NULL (native:
/// `attr is null, skip adjusting.`).
///
/// Ordering nuance (REA audit A9): the two pre-helper gates —
/// `UnknownCreator` and `Disabled` — are checked in that order
/// here, but in the binary they are not ordered branches at all:
/// the replacement `pthread_create` invokes the helper **only if**
/// `dladdr` succeeded **and** the shrink flag is on, and the helper
/// itself never tests the flag. The divergence is observable only
/// in the (unknown creator, disabled) corner of this pure function;
/// the native outcome (no adjustment) is the same either way.
///
/// The size and too-small gates take no `PTHREAD_STACK_MIN`
/// parameter: the binary accepts `default` **or**
/// [`ALT_ACCEPTED_STACK_SIZE`], and its too-small test is the
/// hardcoded `size >> 14 != 0` with log constant
/// [`LOGGED_PTHREAD_STACK_MIN`]. (The earlier port's
/// `requested / 2 < stack_min` formulation diverged for sizes
/// 16384–32767 when the caller passed `stack_min = 16384`.)
pub fn shrink_decision(
    shrink_enabled: bool,
    creator_so: Option<&str>,
    ignored_patterns: &[String],
    attr_present: bool,
    requested_stack_size: usize,
    default_stack_size: usize,
) -> ShrinkDecision {
    let creator = match creator_so {
        Some(c) => c,
        None => return ShrinkDecision::UnknownCreator,
    };
    if !shrink_enabled {
        return ShrinkDecision::Disabled;
    }
    // Helper branch 0: attr == NULL.
    if !attr_present {
        return ShrinkDecision::NullAttr;
    }
    // Helper branch 1: hardcoded libhwui suffix, before the patterns.
    if creator.ends_with(HWUI_CREATOR_SUFFIX) {
        return ShrinkDecision::HwuiCreator {
            creator_so: creator.to_string(),
        };
    }
    for pat in ignored_patterns {
        if pattern::is_match(pat, creator).unwrap_or(false) {
            return ShrinkDecision::IgnoredCreator {
                creator_so: creator.to_string(),
            };
        }
    }
    if requested_stack_size != default_stack_size
        && requested_stack_size != ALT_ACCEPTED_STACK_SIZE
    {
        return ShrinkDecision::NotDefaultSize {
            requested: requested_stack_size,
            default: default_stack_size,
        };
    }
    if requested_stack_size >> TOO_SMALL_SHIFT == 0 {
        return ShrinkDecision::TooSmallToHalve {
            requested: requested_stack_size,
            stack_min: LOGGED_PTHREAD_STACK_MIN,
        };
    }
    ShrinkDecision::Shrink {
        from: requested_stack_size,
        to: requested_stack_size >> 1,
    }
}

/// Bookkeeping counters for observed `pthread_create` calls.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PthreadStats {
    pub creates_seen: usize,
    pub creates_shrunk: usize,
    pub creates_ignored_creator: usize,
    pub creates_unknown_creator: usize,
    /// Creates skipped because the attr was NULL.
    pub creates_null_attr: usize,
    /// Creates skipped by the hardcoded `/libhwui.so` suffix branch.
    pub creates_hwui_creator: usize,
}

/// The pthread hook's model: configuration, install state, resolved
/// originals, and call bookkeeping.
#[derive(Debug)]
pub struct PthreadHook {
    shrink_enabled: bool,
    ignored_patterns: Vec<String>,
    install_state: InstallState,
    /// Resolution state of [`RESOLVED_ORIGINALS`], same order.
    originals_resolved: [bool; 4],
    stats: PthreadStats,
}

impl Default for PthreadHook {
    fn default() -> Self {
        PthreadHook {
            shrink_enabled: false,
            ignored_patterns: Vec::new(),
            install_state: InstallState::NotInstalled,
            originals_resolved: [false; 4],
            stats: PthreadStats::default(),
        }
    }
}

impl PthreadHook {
    pub fn new() -> Self {
        PthreadHook::default()
    }

    /// `setThreadStackShrinkEnabledNative(jboolean)` — stores the flag
    /// in the globals block (byte at `+0`); the internal setter at
    /// `0x1434` also logs
    /// `[*] Calling SetThreadStackShrinkEnabled, enabled: %d`.
    pub fn set_thread_stack_shrink_enabled(&mut self, enabled: bool) {
        self.shrink_enabled = enabled;
    }

    pub fn is_thread_stack_shrink_enabled(&self) -> bool {
        self.shrink_enabled
    }

    /// `setThreadStackShrinkIgnoredCreatorSoPatternsNative(String[])`.
    ///
    /// Evidenced semantics from the JNI layer's log strings:
    /// * a null array clears the previous set
    ///   (`nullptr was past as patterns, clear previous set patterns.`);
    /// * a zero-length array clears it too
    ///   (`Zero-length array was past as patterns, clear previous set patterns.`);
    /// * otherwise the set is replaced, each pattern compiled with
    ///   `regcomp` — a bad one is rejected
    ///   (`Bad pattern: %s, compile error code: %d`).
    ///
    /// `None` models the null array.
    pub fn set_ignored_creator_so_patterns(
        &mut self,
        patterns: Option<Vec<String>>,
    ) -> Result<(), HookError> {
        match patterns {
            None => {
                self.ignored_patterns.clear();
                Ok(())
            }
            Some(list) if list.is_empty() => {
                self.ignored_patterns.clear();
                Ok(())
            }
            Some(list) => {
                for p in &list {
                    pattern::validate(p)?;
                }
                self.ignored_patterns = list;
                Ok(())
            }
        }
    }

    pub fn ignored_creator_so_patterns(&self) -> &[String] {
        &self.ignored_patterns
    }

    /// `enableLoggerNative(jboolean)` in this library forwards the
    /// flag to the common library's `enable_hook_logger`. Modelled
    /// against the engine that owns that switch.
    pub fn enable_logger(engine: &mut HookEngine, enabled: bool) {
        engine.enable_logger(enabled);
    }

    pub fn install_state(&self) -> InstallState {
        self.install_state
    }

    /// Which of [`RESOLVED_ORIGINALS`] have been resolved, same order.
    pub fn originals_resolved(&self) -> [bool; 4] {
        self.originals_resolved
    }

    pub fn stats(&self) -> PthreadStats {
        self.stats
    }

    /// `installHooksNative(jboolean)` + the internal install routine.
    ///
    /// Steps, mirroring the binary:
    /// 1. register the default creator-SO ignore patterns with the
    ///    engine (group [`PTHREAD_HOOK_GROUP`]) — this happens even on
    ///    the ignored path, because it precedes the tail-call;
    /// 2. if shrink is disabled, take the
    ///    `[*] InstallHooks was ignored.` path;
    /// 3. otherwise mark the four originals resolved, pause the
    ///    SO-load monitor, block refresh, register the export-table
    ///    hook and the grouped `pthread_create` hook, enable debug
    ///    with `enable_debug`, disable SIGSEGV protection, refresh,
    ///    unblock, resume.
    ///
    /// A second successful install is a no-op
    /// ([`InstallOutcome::AlreadyInstalled`]); the native code has no
    /// such guard visible, but re-registering would duplicate the
    /// engine's descriptors, which the port refuses — so the state is
    /// tracked here instead.
    pub fn install_hooks(
        &mut self,
        engine: &mut HookEngine,
        enable_debug: bool,
    ) -> Result<InstallOutcome, HookError> {
        if self.install_state == InstallState::Installed {
            return Ok(InstallOutcome::AlreadyInstalled);
        }
        // Step 1: default ignores (idempotent across an Ignored ->
        // Installed retry: ignore rules already present are skipped).
        for pat in DEFAULT_IGNORED_CREATOR_PATTERNS {
            let rule = IgnoreRule::grouped(PTHREAD_HOOK_GROUP, pat);
            match engine.ignore(rule) {
                Ok(()) => {}
                Err(HookError::DuplicateIgnore { .. }) => {}
                Err(e) => return Err(e),
            }
        }
        // Step 2: the ignored path.
        if !self.shrink_enabled {
            self.install_state = InstallState::Ignored;
            return Ok(InstallOutcome::Ignored);
        }
        // Step 3: the real install.
        self.originals_resolved = [true; 4];
        engine.so_load_monitor_mut().pause();
        engine.block_refresh();
        let registration = (|| {
            engine.export_symtable_hook(ExportTableHook {
                library: TARGET_LIBRARY.to_string(),
                symbol: HOOKED_SYMBOL.to_string(),
                replacement: pthread_create_replacement(),
                save_original: false,
            })?;
            engine.register(
                HookDescriptor::grouped(
                    PTHREAD_HOOK_GROUP,
                    HOOK_PATHNAME_REGEX,
                    HOOKED_SYMBOL,
                    pthread_create_replacement(),
                )
                .with_save_original(false),
            )
        })();
        if let Err(e) = registration {
            engine.unblock_refresh();
            engine.so_load_monitor_mut().resume();
            return Err(e);
        }
        engine.enable_debug(enable_debug);
        engine.enable_sigsegv_protection(false);
        // The native calls refresh before unblock; in this port a
        // refresh issued while blocked is deferred (see the engine's
        // blocked_refresh_defers semantics), so the refresh is issued
        // right after unblocking — the observable end state matches
        // the native: hooks applied before install returns.
        engine.unblock_refresh();
        engine.refresh();
        engine.so_load_monitor_mut().resume();
        self.install_state = InstallState::Installed;
        Ok(InstallOutcome::Installed)
    }

    /// Model one call through the replacement `pthread_create`:
    /// decide the stack adjustment and update the bookkeeping. The
    /// effective ignored-pattern set is the union of the defaults the
    /// install path registers and any custom set — in the binary both
    /// live in the same compiled-pattern list the shrink helper walks;
    /// the custom JNI setter replaces the user-supplied portion, so the
    /// port checks defaults first, then the custom set.
    pub fn record_pthread_create(
        &mut self,
        creator_so: Option<&str>,
        attr_present: bool,
        requested_stack_size: usize,
        default_stack_size: usize,
    ) -> ShrinkDecision {
        self.stats.creates_seen += 1;
        let mut patterns: Vec<String> = DEFAULT_IGNORED_CREATOR_PATTERNS
            .iter()
            .map(|s| s.to_string())
            .collect();
        patterns.extend(self.ignored_patterns.iter().cloned());
        let decision = shrink_decision(
            self.shrink_enabled,
            creator_so,
            &patterns,
            attr_present,
            requested_stack_size,
            default_stack_size,
        );
        match &decision {
            ShrinkDecision::Shrink { .. } => self.stats.creates_shrunk += 1,
            ShrinkDecision::IgnoredCreator { .. } => self.stats.creates_ignored_creator += 1,
            ShrinkDecision::UnknownCreator => self.stats.creates_unknown_creator += 1,
            ShrinkDecision::NullAttr => self.stats.creates_null_attr += 1,
            ShrinkDecision::HwuiCreator { .. } => self.stats.creates_hwui_creator += 1,
            _ => {}
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: usize = 1024 * 1024;
    const MIN: usize = 16 * 1024;

    #[test]
    fn install_ignored_when_shrink_disabled() {
        let mut hook = PthreadHook::new();
        let mut engine = HookEngine::new();
        assert_eq!(
            hook.install_hooks(&mut engine, false),
            Ok(InstallOutcome::Ignored)
        );
        assert_eq!(hook.install_state(), InstallState::Ignored);
        // The default ignores were still registered; no hook was.
        assert_eq!(engine.ignores().len(), DEFAULT_IGNORED_CREATOR_PATTERNS.len());
        assert!(engine.registrations().is_empty());
        assert!(engine.export_hooks().is_empty());
        assert_eq!(hook.originals_resolved(), [false; 4]);
    }

    #[test]
    fn install_registers_pthread_create_in_group_4() {
        let mut hook = PthreadHook::new();
        hook.set_thread_stack_shrink_enabled(true);
        let mut engine = HookEngine::new();
        assert_eq!(
            hook.install_hooks(&mut engine, true),
            Ok(InstallOutcome::Installed)
        );
        assert_eq!(hook.originals_resolved(), [true; 4]);
        assert_eq!(engine.registrations().len(), 1);
        let reg = &engine.registrations()[0];
        assert_eq!(reg.descriptor.group, PTHREAD_HOOK_GROUP);
        assert_eq!(reg.descriptor.symbol, "pthread_create");
        assert_eq!(reg.descriptor.pathname_regex, ".*/.*\\.so$");
        assert_eq!(reg.descriptor.replacement.signature, CallbackSig::PthreadCreate);
        // Install refreshes before returning.
        assert_eq!(engine.applied_count(), 1);
        assert_eq!(engine.export_hooks().len(), 1);
        assert_eq!(engine.export_hooks()[0].library, "libc.so");
        assert!(engine.is_debug_enabled());
        assert!(!engine.is_sigsegv_protection_enabled());
        assert!(!engine.is_refresh_blocked());
        // Second install is a no-op.
        assert_eq!(
            hook.install_hooks(&mut engine, true),
            Ok(InstallOutcome::AlreadyInstalled)
        );
    }

    #[test]
    fn ignored_then_enabled_install_works() {
        let mut hook = PthreadHook::new();
        let mut engine = HookEngine::new();
        assert_eq!(
            hook.install_hooks(&mut engine, false),
            Ok(InstallOutcome::Ignored)
        );
        hook.set_thread_stack_shrink_enabled(true);
        assert_eq!(
            hook.install_hooks(&mut engine, false),
            Ok(InstallOutcome::Installed)
        );
    }

    #[test]
    fn pattern_set_clear_and_validation() {
        let mut hook = PthreadHook::new();
        hook.set_ignored_creator_so_patterns(Some(vec![".*libfoo\\.so$".to_string()]))
            .unwrap();
        assert_eq!(hook.ignored_creator_so_patterns().len(), 1);
        // Zero-length clears, like the native log line says.
        hook.set_ignored_creator_so_patterns(Some(Vec::new())).unwrap();
        assert!(hook.ignored_creator_so_patterns().is_empty());
        hook.set_ignored_creator_so_patterns(Some(vec![".*libfoo\\.so$".to_string()]))
            .unwrap();
        // Null clears too.
        hook.set_ignored_creator_so_patterns(None).unwrap();
        assert!(hook.ignored_creator_so_patterns().is_empty());
        // Bad patterns are rejected and the old set survives.
        hook.set_ignored_creator_so_patterns(Some(vec![".*libfoo\\.so$".to_string()]))
            .unwrap();
        assert!(hook
            .set_ignored_creator_so_patterns(Some(vec![String::new()]))
            .is_err());
        assert_eq!(hook.ignored_creator_so_patterns().len(), 1);
    }

    #[test]
    fn shrink_decision_chain() {
        let pats: Vec<String> = vec![".*libignored\\.so$".to_string()];
        // Unknown caller first (dladdr failure path).
        assert_eq!(
            shrink_decision(true, None, &pats, true, DEFAULT, DEFAULT),
            ShrinkDecision::UnknownCreator
        );
        // Disabled.
        assert_eq!(
            shrink_decision(false, Some("/x/liba.so"), &pats, true, DEFAULT, DEFAULT),
            ShrinkDecision::Disabled
        );
        // Null attr: the helper's first branch.
        assert_eq!(
            shrink_decision(true, Some("/x/liba.so"), &pats, false, DEFAULT, DEFAULT),
            ShrinkDecision::NullAttr
        );
        // Ignored creator.
        assert!(matches!(
            shrink_decision(true, Some("/x/libignored.so"), &pats, true, DEFAULT, DEFAULT),
            ShrinkDecision::IgnoredCreator { .. }
        ));
        // Non-default size (and not the extra accepted constant): give up.
        assert_eq!(
            shrink_decision(true, Some("/x/liba.so"), &pats, true, DEFAULT / 2, DEFAULT),
            ShrinkDecision::NotDefaultSize {
                requested: DEFAULT / 2,
                default: DEFAULT
            }
        );
        // Too small: requested == default but `size >> 14 == 0`; the
        // logged stack_min is the binary's hardcoded 8192.
        assert_eq!(
            shrink_decision(true, Some("/x/liba.so"), &pats, true, MIN / 2, MIN / 2),
            ShrinkDecision::TooSmallToHalve {
                requested: MIN / 2,
                stack_min: LOGGED_PTHREAD_STACK_MIN
            }
        );
        assert_eq!(LOGGED_PTHREAD_STACK_MIN, 8192);
        // The happy path: halve.
        assert_eq!(
            shrink_decision(true, Some("/x/liba.so"), &pats, true, DEFAULT, DEFAULT),
            ShrinkDecision::Shrink {
                from: DEFAULT,
                to: DEFAULT / 2
            }
        );
    }

    #[test]
    fn shrink_accepts_alt_stack_size_0x104000() {
        // REFUTED-1: 0x104000 is accepted even when it differs from
        // the (lazily measured) default.
        let pats: Vec<String> = Vec::new();
        assert_eq!(ALT_ACCEPTED_STACK_SIZE, 1_064_960);
        assert_eq!(
            shrink_decision(
                true,
                Some("/x/liba.so"),
                &pats,
                true,
                ALT_ACCEPTED_STACK_SIZE,
                DEFAULT
            ),
            ShrinkDecision::Shrink {
                from: ALT_ACCEPTED_STACK_SIZE,
                to: ALT_ACCEPTED_STACK_SIZE / 2
            }
        );
    }

    #[test]
    fn shrink_too_small_gate_is_shift_test() {
        // REFUTED-2: sizes 16384..=32767 pass the binary's
        // `size >> 14 != 0` gate and are halved — the old
        // `size / 2 < 16384` formulation wrongly rejected them.
        let pats: Vec<String> = Vec::new();
        for size in [MIN_SHRINKABLE_STACK_SIZE, 20_000, 32_767] {
            assert_eq!(
                shrink_decision(true, Some("/x/liba.so"), &pats, true, size, size),
                ShrinkDecision::Shrink {
                    from: size,
                    to: size / 2
                },
                "size {size}"
            );
        }
        // Just below the shift threshold: too small.
        assert_eq!(
            shrink_decision(
                true,
                Some("/x/liba.so"),
                &pats,
                true,
                MIN_SHRINKABLE_STACK_SIZE - 1,
                MIN_SHRINKABLE_STACK_SIZE - 1
            ),
            ShrinkDecision::TooSmallToHalve {
                requested: MIN_SHRINKABLE_STACK_SIZE - 1,
                stack_min: LOGGED_PTHREAD_STACK_MIN
            }
        );
    }

    #[test]
    fn shrink_null_attr_and_hwui_precede_patterns() {
        // NEW-1 / NEW-2: both new branches run before the pattern
        // loop — here the pattern would match every creator.
        let pats: Vec<String> = vec![".*\\.so$".to_string()];
        assert_eq!(
            shrink_decision(
                true,
                Some("/system/lib/libhwui.so"),
                &pats,
                false,
                DEFAULT,
                DEFAULT
            ),
            ShrinkDecision::NullAttr
        );
        assert!(matches!(
            shrink_decision(
                true,
                Some("/system/lib/libhwui.so"),
                &pats,
                true,
                DEFAULT,
                DEFAULT
            ),
            ShrinkDecision::HwuiCreator { .. }
        ));
        // A creator merely containing the suffix mid-path does not
        // hit the suffix branch; it falls through to the pattern loop.
        assert!(matches!(
            shrink_decision(
                true,
                Some("/x/libhwui.so/libfoo.so"),
                &pats,
                true,
                DEFAULT,
                DEFAULT
            ),
            ShrinkDecision::IgnoredCreator { .. }
        ));
    }

    #[test]
    fn default_stack_size_resolution_fallback() {
        assert_eq!(resolve_default_stack_size(0), FALLBACK_DEFAULT_STACK_SIZE);
        assert_eq!(FALLBACK_DEFAULT_STACK_SIZE, 0xfc000);
        assert_eq!(resolve_default_stack_size(123_456), 123_456);
    }

    #[test]
    fn libstdcxx_pattern_matches_binary_bytes() {
        // NEW-3: the stored pattern is the binary's exact bytes,
        // with the dot before the first `so` unescaped.
        assert!(DEFAULT_IGNORED_CREATOR_PATTERNS
            .contains(&".*libstdc\\+\\+.so\\.so$"));
        assert!(!DEFAULT_IGNORED_CREATOR_PATTERNS
            .contains(&".*libstdc\\+\\+\\.so\\.so$"));
        // …and it still matches the real creator name.
        let pats: Vec<String> = DEFAULT_IGNORED_CREATOR_PATTERNS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(matches!(
            shrink_decision(
                true,
                Some("/x/libstdc++.so.so"),
                &pats,
                true,
                DEFAULT,
                DEFAULT
            ),
            ShrinkDecision::IgnoredCreator { .. }
        ));
    }

    #[test]
    fn record_create_bookkeeping() {
        let mut hook = PthreadHook::new();
        hook.set_thread_stack_shrink_enabled(true);
        // Default ignore list includes the matrix libraries themselves.
        let d = hook.record_pthread_create(
            Some("/data/app/libmatrix-pthreadhook.so"),
            true,
            DEFAULT,
            DEFAULT,
        );
        assert!(matches!(d, ShrinkDecision::IgnoredCreator { .. }));
        let d = hook.record_pthread_create(Some("/data/app/libapp.so"), true, DEFAULT, DEFAULT);
        assert_eq!(
            d,
            ShrinkDecision::Shrink {
                from: DEFAULT,
                to: DEFAULT / 2
            }
        );
        let d = hook.record_pthread_create(None, true, DEFAULT, DEFAULT);
        assert_eq!(d, ShrinkDecision::UnknownCreator);
        // Null attr and the libhwui suffix branch are booked too.
        let d = hook.record_pthread_create(Some("/data/app/libapp.so"), false, DEFAULT, DEFAULT);
        assert_eq!(d, ShrinkDecision::NullAttr);
        let d = hook.record_pthread_create(
            Some("/system/lib/libhwui.so"),
            true,
            DEFAULT,
            DEFAULT,
        );
        assert!(matches!(d, ShrinkDecision::HwuiCreator { .. }));
        let stats = hook.stats();
        assert_eq!(stats.creates_seen, 5);
        assert_eq!(stats.creates_shrunk, 1);
        assert_eq!(stats.creates_ignored_creator, 1);
        assert_eq!(stats.creates_unknown_creator, 1);
        assert_eq!(stats.creates_null_attr, 1);
        assert_eq!(stats.creates_hwui_creator, 1);
    }
}

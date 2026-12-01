//! [`HookEngine`]: the bookkeeping model of the xHook engine in
//! `libmatrix-hookcommon.so`, plus the `HookManager` JNI lifecycle.
//!
//! Native shape being modelled:
//!
//! * Registrations and ignore rules accumulate in request lists
//!   (`xh_core_register` / `xh_core_grouped_register` /
//!   `xh_core_ignore` / `xh_core_grouped_ignore`, behind the 4-byte
//!   `xhook_*` veneers at `0x136c1..=0x136f1`).
//! * `xh_core_refresh` (372 bytes) walks `/proc/self/maps`
//!   (`xh_maps_*`, tag `Matrix.Maps`), opens each matching SO
//!   (`xh_core_elf_open`), and rewrites the GOT/PLT slots
//!   (`xh_elf_hook`, 960 bytes; log line `hooking %s in %s`).
//!   **That rewriting is the part this port deliberately does not do** —
//!   here, "refresh" only transitions registrations from
//!   [`HookStatus::Pending`] to [`HookStatus::Applied`].
//! * `xh_core_block_refresh` / `xh_core_unblock_refresh` gate refresh;
//!   the pthread library blocks refresh while it registers and unblocks
//!   afterwards.
//! * `xh_core_clear` empties the request lists.
//! * The JNI layer (`com.tencent.matrix.hook.HookManager`) is two-phase
//!   and once-only, with log lines `doPreHookInitializeNative was
//!   already called.` / `doFinalInitializeNative was already called.`:
//!   pre-hook initialization resolves the Java class + the static
//!   `getStack()Ljava/lang/String;` method (globals
//!   `m_class_HookManager` / `m_method_getStack`), installs the SO-load
//!   monitor and initialises the reentrancy guard; final
//!   initialization calls `xhook_enable_debug(flag)`,
//!   `xhook_enable_sigsegv_protection(!flag)` (the boolean negation is
//!   computed with a `clz`/`lsr` trick in the binary), then
//!   `xhook_refresh(0)`, logging `Fail to call xhook_refresh, ret: %d`
//!   on failure.

use crate::hook::{ExportTableHook, HookDescriptor, HookError, IgnoreRule};
use crate::pattern;
use crate::soload::SoLoadMonitor;

/// Whether a registration has been through a refresh yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookStatus {
    /// Registered but not yet applied by a refresh.
    Pending,
    /// Applied by a refresh. (In the native engine: the GOT/PLT slots
    /// of every then-loaded matching SO have been rewritten. Here:
    /// bookkeeping only.)
    Applied,
}

/// A stored registration and its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub descriptor: HookDescriptor,
    pub status: HookStatus,
}

/// The outcome of a once-only JNI initialization entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    /// The initialization ran.
    Done,
    /// It had already run; the call was a logged no-op, exactly like
    /// the native `... was already called.` path.
    AlreadyCalled,
}

/// The outcome of a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// This many pending registrations were applied.
    Applied(usize),
    /// Refresh is blocked (`xhook_block_refresh`); nothing was applied
    /// and this many registrations remain pending.
    Blocked(usize),
}

/// The hook engine's bookkeeping model. One instance plays the role of
/// the native engine's global state.
#[derive(Debug, Default)]
pub struct HookEngine {
    registrations: Vec<Registration>,
    ignores: Vec<IgnoreRule>,
    export_hooks: Vec<ExportTableHook>,
    refresh_blocked: bool,
    debug_enabled: bool,
    sigsegv_protection_enabled: bool,
    logger_enabled: bool,
    pre_hook_initialized: bool,
    final_initialized: bool,
    so_load_monitor: SoLoadMonitor,
}

impl HookEngine {
    pub fn new() -> Self {
        HookEngine::default()
    }

    // ---- registration (xhook_register / xhook_grouped_register) ----

    /// Register one hook. The descriptor is validated (pattern compiles,
    /// symbol non-empty) and must not duplicate an existing
    /// registration. New registrations start [`HookStatus::Pending`].
    pub fn register(&mut self, descriptor: HookDescriptor) -> Result<(), HookError> {
        pattern::validate(&descriptor.pathname_regex)?;
        if descriptor.symbol.is_empty() {
            return Err(HookError::EmptySymbol);
        }
        let duplicate = self.registrations.iter().any(|r| {
            r.descriptor.group == descriptor.group
                && r.descriptor.pathname_regex == descriptor.pathname_regex
                && r.descriptor.symbol == descriptor.symbol
        });
        if duplicate {
            return Err(HookError::DuplicateHook {
                group: descriptor.group,
                pathname_regex: descriptor.pathname_regex,
                symbol: descriptor.symbol,
            });
        }
        self.registrations.push(Registration {
            descriptor,
            status: HookStatus::Pending,
        });
        Ok(())
    }

    /// Register one ignore rule (`xhook_ignore` / `xhook_grouped_ignore`).
    pub fn ignore(&mut self, rule: IgnoreRule) -> Result<(), HookError> {
        pattern::validate(&rule.pathname_regex)?;
        if let Some(symbol) = &rule.symbol {
            if symbol.is_empty() {
                return Err(HookError::EmptySymbol);
            }
        }
        if self.ignores.contains(&rule) {
            return Err(HookError::DuplicateIgnore {
                group: rule.group,
                pathname_regex: rule.pathname_regex,
                symbol: rule.symbol,
            });
        }
        self.ignores.push(rule);
        Ok(())
    }

    /// Register one export-symbol-table hook
    /// (`xhook_export_symtable_hook`).
    pub fn export_symtable_hook(&mut self, hook: ExportTableHook) -> Result<(), HookError> {
        if hook.library.is_empty() {
            return Err(HookError::EmptyLibrary);
        }
        if hook.symbol.is_empty() {
            return Err(HookError::EmptySymbol);
        }
        let duplicate = self
            .export_hooks
            .iter()
            .any(|h| h.library == hook.library && h.symbol == hook.symbol);
        if duplicate {
            return Err(HookError::DuplicateExportHook {
                library: hook.library,
                symbol: hook.symbol,
            });
        }
        self.export_hooks.push(hook);
        Ok(())
    }

    // ---- refresh lifecycle (xhook_refresh / block / clear) ----

    /// `xhook_block_refresh()`.
    pub fn block_refresh(&mut self) {
        self.refresh_blocked = true;
    }

    /// `xhook_unblock_refresh()`.
    pub fn unblock_refresh(&mut self) {
        self.refresh_blocked = false;
    }

    pub fn is_refresh_blocked(&self) -> bool {
        self.refresh_blocked
    }

    /// `xhook_refresh(0)`: apply every pending registration — unless
    /// refresh is blocked, in which case nothing is applied.
    pub fn refresh(&mut self) -> RefreshOutcome {
        let pending = self
            .registrations
            .iter()
            .filter(|r| r.status == HookStatus::Pending)
            .count();
        if self.refresh_blocked {
            return RefreshOutcome::Blocked(pending);
        }
        for r in &mut self.registrations {
            r.status = HookStatus::Applied;
        }
        RefreshOutcome::Applied(pending)
    }

    /// `xhook_clear()`: drop all registrations, ignore rules, and
    /// export-table hooks. Engine flags and the JNI lifecycle state are
    /// untouched (the native clear only empties the request lists).
    pub fn clear(&mut self) {
        self.registrations.clear();
        self.ignores.clear();
        self.export_hooks.clear();
    }

    // ---- engine flags ----

    /// `xhook_enable_debug(flag)`.
    pub fn enable_debug(&mut self, flag: bool) {
        self.debug_enabled = flag;
    }

    pub fn is_debug_enabled(&self) -> bool {
        self.debug_enabled
    }

    /// `xhook_enable_sigsegv_protection(flag)`.
    pub fn enable_sigsegv_protection(&mut self, flag: bool) {
        self.sigsegv_protection_enabled = flag;
    }

    pub fn is_sigsegv_protection_enabled(&self) -> bool {
        self.sigsegv_protection_enabled
    }

    /// `enable_hook_logger(flag)` — the logger switch exported by the
    /// common library (@ `0xf3fd`) and driven from the pthread
    /// library's `enableLoggerNative` JNI entry.
    pub fn enable_logger(&mut self, flag: bool) {
        self.logger_enabled = flag;
    }

    pub fn is_logger_enabled(&self) -> bool {
        self.logger_enabled
    }

    // ---- HookManager JNI lifecycle ----

    /// `HookManager.doPreHookInitializeNative()` (300 bytes @ `0xf091`).
    ///
    /// Once-only. On the first call it installs the SO-load monitor
    /// (the native call also caches the `HookManager` Java class and
    /// its static `getStack` method for `get_java_stacktrace`, and
    /// initialises the reentrancy guard — none of which have a safe
    /// data form beyond this state bit).
    pub fn do_pre_hook_initialize(&mut self) -> InitOutcome {
        if self.pre_hook_initialized {
            return InitOutcome::AlreadyCalled;
        }
        self.so_load_monitor.install();
        self.pre_hook_initialized = true;
        InitOutcome::Done
    }

    /// `HookManager.doFinalInitializeNative(JNIEnv, jclass, jboolean)`
    /// (128 bytes @ `0xf1bd`).
    ///
    /// Once-only, and (port-level sequencing rule) only after pre-hook
    /// initialization. Mirrors the binary: enables debug with the
    /// argument, enables SIGSEGV protection with its negation, then
    /// refreshes.
    pub fn do_final_initialize(&mut self, enable_debug: bool) -> Result<InitOutcome, HookError> {
        if self.final_initialized {
            return Ok(InitOutcome::AlreadyCalled);
        }
        if !self.pre_hook_initialized {
            return Err(HookError::NotPreInitialized);
        }
        self.enable_debug(enable_debug);
        self.enable_sigsegv_protection(!enable_debug);
        self.refresh();
        self.final_initialized = true;
        Ok(InitOutcome::Done)
    }

    pub fn is_pre_hook_initialized(&self) -> bool {
        self.pre_hook_initialized
    }

    pub fn is_final_initialized(&self) -> bool {
        self.final_initialized
    }

    // ---- inspection ----

    pub fn registrations(&self) -> &[Registration] {
        &self.registrations
    }

    pub fn ignores(&self) -> &[IgnoreRule] {
        &self.ignores
    }

    pub fn export_hooks(&self) -> &[ExportTableHook] {
        &self.export_hooks
    }

    pub fn pending_count(&self) -> usize {
        self.registrations
            .iter()
            .filter(|r| r.status == HookStatus::Pending)
            .count()
    }

    pub fn applied_count(&self) -> usize {
        self.registrations
            .iter()
            .filter(|r| r.status == HookStatus::Applied)
            .count()
    }

    /// Is `pathname` ignored for `symbol` in `group`? A rule with no
    /// symbol ignores the whole library (the pthread library's form).
    pub fn is_ignored(&self, group: u32, pathname: &str, symbol: &str) -> bool {
        self.ignores.iter().any(|rule| {
            rule.group == group
                && (rule.symbol.is_none() || rule.symbol.as_deref() == Some(symbol))
                && pattern::is_match(&rule.pathname_regex, pathname).unwrap_or(false)
        })
    }

    pub fn so_load_monitor(&self) -> &SoLoadMonitor {
        &self.so_load_monitor
    }

    pub fn so_load_monitor_mut(&mut self) -> &mut SoLoadMonitor {
        &mut self.so_load_monitor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::{CallbackSig, Replacement};

    fn desc(symbol: &str) -> HookDescriptor {
        HookDescriptor::new(
            ".*/.*\\.so$",
            symbol,
            Replacement::new(1, "replacement", CallbackSig::Generic),
        )
    }

    #[test]
    fn register_and_refresh() {
        let mut e = HookEngine::new();
        e.register(desc("pthread_create")).unwrap();
        assert_eq!(e.pending_count(), 1);
        assert_eq!(e.refresh(), RefreshOutcome::Applied(1));
        assert_eq!(e.applied_count(), 1);
        assert_eq!(e.refresh(), RefreshOutcome::Applied(0));
    }

    #[test]
    fn duplicate_and_invalid_rejected() {
        let mut e = HookEngine::new();
        e.register(desc("open")).unwrap();
        assert!(matches!(
            e.register(desc("open")),
            Err(HookError::DuplicateHook { .. })
        ));
        // Same symbol under a different group is a different hook.
        let mut g = desc("open");
        g.group = 4;
        assert!(e.register(g).is_ok());
        // Empty symbol and bad pattern.
        let mut bad = desc("");
        assert!(matches!(e.register(bad.clone()), Err(HookError::EmptySymbol)));
        bad.symbol = "x".to_string();
        bad.pathname_regex = String::new();
        assert!(matches!(e.register(bad), Err(HookError::BadPattern(_))));
    }

    #[test]
    fn blocked_refresh_defers() {
        let mut e = HookEngine::new();
        e.register(desc("read")).unwrap();
        e.block_refresh();
        assert_eq!(e.refresh(), RefreshOutcome::Blocked(1));
        assert_eq!(e.pending_count(), 1);
        e.unblock_refresh();
        assert_eq!(e.refresh(), RefreshOutcome::Applied(1));
    }

    #[test]
    fn clear_empties_lists() {
        let mut e = HookEngine::new();
        e.register(desc("write")).unwrap();
        e.ignore(IgnoreRule::grouped(4, ".*libc\\.so$")).unwrap();
        e.clear();
        assert!(e.registrations().is_empty());
        assert!(e.ignores().is_empty());
    }

    #[test]
    fn jni_lifecycle_is_two_phase_and_once_only() {
        let mut e = HookEngine::new();
        assert_eq!(
            e.do_final_initialize(true),
            Err(HookError::NotPreInitialized)
        );
        assert_eq!(e.do_pre_hook_initialize(), InitOutcome::Done);
        assert_eq!(e.do_pre_hook_initialize(), InitOutcome::AlreadyCalled);
        assert!(e.so_load_monitor().is_installed());
        assert_eq!(e.do_final_initialize(true), Ok(InitOutcome::Done));
        assert!(e.is_debug_enabled());
        // The binary passes the argument's negation to the SIGSEGV switch.
        assert!(!e.is_sigsegv_protection_enabled());
        assert_eq!(e.do_final_initialize(false), Ok(InitOutcome::AlreadyCalled));
    }

    #[test]
    fn ignore_matching() {
        let mut e = HookEngine::new();
        e.ignore(IgnoreRule::grouped(4, ".*libc\\.so$")).unwrap();
        assert!(e.is_ignored(4, "/system/lib/libc.so", "pthread_create"));
        assert!(!e.is_ignored(0, "/system/lib/libc.so", "pthread_create"));
        assert!(!e.is_ignored(4, "/data/app/libfoo.so", "pthread_create"));
    }
}

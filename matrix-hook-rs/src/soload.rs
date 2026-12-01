//! The SO-load monitor: `matrix::InstallSoLoadMonitor()` and friends
//! in `libmatrix-hookcommon.so`.
//!
//! Evidence:
//! * `matrix::InstallSoLoadMonitor()` @ `0xf5d1` (1136 bytes) hooks the
//!   linker's own `dlopen` / `android_dlopen_ext` / `dlclose`, finding
//!   the originals under their internal linker symbol names (all in
//!   `.rodata`, tag `Matrix.SoLoadMonitor`): `__dl___loader_dlopen`,
//!   `__dl__Z8__dlopenPKciPKv`, `__loader_dlopen`, and the analogous
//!   triples for `android_dlopen_ext` and `dlclose`. Failure strings:
//!   `Fail to find original dlopen.`, `Fail to register dlopen hook
//!   handler.`, etc. It refuses Android N / N_MR1:
//!   `Does not support N and N_MR1 so far.`
//! * `matrix::AddOnSoLoadCallback(void (*)(const char *))` @ `0xfaed`
//!   registers a callback fired with each newly loaded SO's path.
//! * `matrix::PauseLoadSo()` @ `0xfb5d` / `matrix::ResumeLoadSo()` @
//!   `0xfbb1` bracket critical sections — the pthread library calls them
//!   around its hook registration so its own registration activity is
//!   not reported as fresh loads.
//! * `doPreHookInitializeNative` calls `InstallSoLoadMonitor()` (and
//!   `rp_init()`, the reentrancy-prevention guard whose strings read
//!   `ReentrantPrevention` / `calling rp_release() before rp_acquire`).
//!
//! This module models that monitor as data: install-once lifecycle,
//! pause/resume, a callback registry (names as data), and a load-event
//! log. No linker is hooked.

/// The loader entry points the monitor hooks, with the internal linker
/// symbol names it resolves them by — verbatim from `.rodata`.
pub const MONITORED_LOADERS: [(&str, [&str; 3]); 3] = [
    (
        "dlopen",
        ["__dl___loader_dlopen", "__dl__Z8__dlopenPKciPKv", "__loader_dlopen"],
    ),
    (
        "android_dlopen_ext",
        [
            "__dl___loader_android_dlopen_ext",
            "__dl__Z20__android_dlopen_extPKciPK17android_dlextinfoPKv",
            "__loader_android_dlopen_ext",
        ],
    ),
    (
        "dlclose",
        ["__dl___loader_dlclose", "__dl__Z9__dlclosePv", "__loader_dlclose"],
    ),
];

/// The pathname patterns the SO-load monitor itself ignores (its own
/// libraries, the linker, and known-noisy system libraries) — verbatim
/// from `libmatrix-hookcommon.so` `.rodata`. The pthread library ships
/// the same list for its creator-SO ignore patterns.
pub const MONITOR_IGNORE_PATTERNS: [&str; 23] = [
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
    ".*libstdc\\+\\+\\.so\\.so$",
    ".*libstlport_shared\\.so$",
    ".*/libwebviewchromium_loader\\.so$",
    ".*/libmatrix-hookcommon\\.so$",
    ".*/libmatrix-memoryhook\\.so$",
    ".*/libmatrix-pthreadhook\\.so$",
    ".*/libmatrix-opengl-leak\\.so$",
    ".*/libmatrix-memguard\\.so$",
    ".*/libTcpOptimizer\\.mobiledata\\.samsung\\.so$",
    ".*/libmatrix-traffic\\.so$",
    ".*/linker$",
    ".*/libdl\\.so$",
    ".*/libpatrons\\.so$",
];

/// The SO-load monitor's bookkeeping model.
#[derive(Debug, Default)]
pub struct SoLoadMonitor {
    installed: bool,
    paused: bool,
    /// Callback names, in registration order (`AddOnSoLoadCallback`).
    callbacks: Vec<String>,
    /// Every load path observed, in order (the monitor's event log).
    observed_loads: Vec<String>,
}

impl SoLoadMonitor {
    pub fn new() -> Self {
        SoLoadMonitor::default()
    }

    /// `matrix::InstallSoLoadMonitor()`. Installs once; a second call
    /// is a no-op and returns `false` (the native install path is
    /// reached only from the once-guarded pre-hook initialization).
    pub fn install(&mut self) -> bool {
        if self.installed {
            return false;
        }
        self.installed = true;
        true
    }

    pub fn is_installed(&self) -> bool {
        self.installed
    }

    /// `matrix::AddOnSoLoadCallback(...)` — the callback is recorded by
    /// name (callbacks are data in this port).
    pub fn add_callback(&mut self, name: impl Into<String>) {
        self.callbacks.push(name.into());
    }

    pub fn callbacks(&self) -> &[String] {
        &self.callbacks
    }

    /// `matrix::PauseLoadSo()`.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// `matrix::ResumeLoadSo()`.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Record one observed load. Returns the names of the callbacks
    /// that would fire for it: none while paused or before install,
    /// and none for pathnames on the monitor's own ignore list.
    pub fn on_so_loaded(&mut self, pathname: &str) -> Vec<String> {
        self.observed_loads.push(pathname.to_string());
        if !self.installed || self.paused {
            return Vec::new();
        }
        for pattern in MONITOR_IGNORE_PATTERNS {
            if crate::pattern::is_match(pattern, pathname).unwrap_or(false) {
                return Vec::new();
            }
        }
        self.callbacks.clone()
    }

    pub fn observed_loads(&self) -> &[String] {
        &self.observed_loads
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_is_once_only() {
        let mut m = SoLoadMonitor::new();
        assert!(m.install());
        assert!(!m.install());
        assert!(m.is_installed());
    }

    #[test]
    fn callbacks_fire_only_when_live_and_not_ignored() {
        let mut m = SoLoadMonitor::new();
        m.add_callback("cb1");
        // Not installed yet: no firing, but the load is observed.
        assert!(m.on_so_loaded("/data/app/libfoo.so").is_empty());
        m.install();
        assert_eq!(m.on_so_loaded("/data/app/libfoo.so"), vec!["cb1".to_string()]);
        // The monitor's own libraries are ignored.
        assert!(m.on_so_loaded("/data/app/libmatrix-hookcommon.so").is_empty());
        assert!(m.on_so_loaded("/system/lib/libc.so").is_empty());
        // Paused: observed but not reported.
        m.pause();
        assert!(m.on_so_loaded("/data/app/libbar.so").is_empty());
        m.resume();
        assert_eq!(m.on_so_loaded("/data/app/libbar.so"), vec!["cb1".to_string()]);
        assert_eq!(m.observed_loads().len(), 6);
    }
}

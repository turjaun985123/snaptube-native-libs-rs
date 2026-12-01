//! Mirror of `com.pgl.ssdk.ces.out.PglSSManager` (and the tiny
//! `PglSupport`) on top of a [`NativeBackend`].
//!
//! Behaviour recovered from the DEX bytecode:
//!
//! * `getInitStatus()` returns one of the `INIT_STATUS_*` constants
//!   below (exact values read from the class's `static_values`).
//! * Every operational method first checks the internal status word
//!   (`com.pgl.ssdk.ces.b.d()`, where **0 means ready** — the same
//!   numbering as `INIT_STATUS_OK`) and returns `null` / does nothing
//!   when it is non-zero.
//! * `getToken()` delegates to the SSDK core once ready.
//! * `getSofChara()` is a **stub in this build**: its bytecode is
//!   literally `const/4 v0, 0; return-object v0` — it always returns
//!   `null`, whatever the native library does.
//! * `getECForBidding()` is `const-wide/16 0; return-wide` — always 0.
//! * `getFeatureHash(String, byte[])` delegates to
//!   `ces.b.a(String, byte[])`, which ends in native code
//!   [`crate::codes::FEATURE_HASH`] (224).
//! * `reportNow(String, Map)` runs only when ready and increments the
//!   manager's internal report counter (field `c`) once per call.
//! * `PglSupport.getBootid()` is `meta(172, null, null)` cast to
//!   `String` — see [`get_boot_id`].

use std::collections::BTreeMap;

use crate::codes;
use crate::config::PglSsConfig;
use crate::{MetaValue, NativeBackend, UnavailableBackend};

/// `PglSSManager.INIT_STATUS_OK`.
pub const INIT_STATUS_OK: i32 = 0;
/// `PglSSManager.INIT_STATUS_UNINITIALIZE`.
pub const INIT_STATUS_UNINITIALIZE: i32 = 1;
/// `PglSSManager.INIT_STATUS_FAIL_SO_MISSING`.
pub const INIT_STATUS_FAIL_SO_MISSING: i32 = 2;
/// `PglSSManager.INIT_STATUS_FAIL_SO_LOADFAIL`.
pub const INIT_STATUS_FAIL_SO_LOADFAIL: i32 = 3;
/// `PglSSManager.INIT_STATUS_FAIL_CONTEXT_NULL`.
pub const INIT_STATUS_FAIL_CONTEXT_NULL: i32 = 4;

/// `PglSSManager.REPORT_SCENE_ADSHOW` — the report scene used for ad
/// impressions.
pub const REPORT_SCENE_ADSHOW: &str = "AdShow";

/// Init status of a [`PglSsManager`], mirroring the Java constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitStatus {
    /// `INIT_STATUS_OK` (0).
    Ok,
    /// `INIT_STATUS_UNINITIALIZE` (1) — the pre-`init` state.
    #[default]
    Uninitialized,
    /// `INIT_STATUS_FAIL_SO_MISSING` (2) — `libnms.so` not found.
    FailSoMissing,
    /// `INIT_STATUS_FAIL_SO_LOADFAIL` (3) — found but failed to load.
    FailSoLoadFail,
    /// `INIT_STATUS_FAIL_CONTEXT_NULL` (4).
    FailContextNull,
}

impl InitStatus {
    /// The raw Java constant.
    pub fn raw(self) -> i32 {
        match self {
            InitStatus::Ok => INIT_STATUS_OK,
            InitStatus::Uninitialized => INIT_STATUS_UNINITIALIZE,
            InitStatus::FailSoMissing => INIT_STATUS_FAIL_SO_MISSING,
            InitStatus::FailSoLoadFail => INIT_STATUS_FAIL_SO_LOADFAIL,
            InitStatus::FailContextNull => INIT_STATUS_FAIL_CONTEXT_NULL,
        }
    }
}

/// Whether the native library is available to the loader
/// (`com.pgl.ssdk.av`, the SSDK's own `.so` extractor/loader, is fed
/// the name `"nms"` by `com.pgl.ssdk.ces.b`'s factory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoState {
    /// Present and loaded successfully.
    Loaded,
    /// Not present in the APK / extraction failed.
    Missing,
    /// Present, but loading it failed.
    LoadFailed,
}

/// Mirror of `PglSSManager`. Generic over the [`NativeBackend`] that
/// stands in for `libnms.so`'s `meta()`; use [`UnavailableBackend`]
/// (the default) to model a device where the library is absent.
#[derive(Debug)]
pub struct PglSsManager<B: NativeBackend = UnavailableBackend> {
    config: Option<PglSsConfig>,
    status: InitStatus,
    load_error: Option<String>,
    backend: B,
    device_id: Option<String>,
    gaid: Option<String>,
    custom_info: BTreeMap<String, String>,
    report_count: i32,
}

impl PglSsManager<UnavailableBackend> {
    /// A fresh, uninitialised manager (`INIT_STATUS_UNINITIALIZE`),
    /// like the state before `PglSSManager.init(...)` is called.
    pub fn new() -> Self {
        PglSsManager {
            config: None,
            status: InitStatus::Uninitialized,
            load_error: None,
            backend: UnavailableBackend,
            device_id: None,
            gaid: None,
            custom_info: BTreeMap::new(),
            report_count: 0,
        }
    }
}

impl<B: NativeBackend> PglSsManager<B> {
    /// Mirror of `PglSSManager.init(context, config, …)`.
    ///
    /// `context_present` models the Android `Context != null` check;
    /// `so` models the outcome of the SSDK loader (`av.b(ctx, "nms")`)
    /// that the Java factory consults before constructing the core.
    /// The four extra `String` parameters of the Java `init` are
    /// identifiers forwarded to the core; they are accepted here as
    /// `device_id` / `gaid` seeds via the setters after init, exactly
    /// where the Java API exposes them (`setDeviceId`, `setGaid`).
    pub fn init(config: PglSsConfig, context_present: bool, so: SoState, backend: B) -> Self {
        let (status, load_error) = if !context_present {
            (
                InitStatus::FailContextNull,
                Some("context is null".to_string()),
            )
        } else {
            match so {
                SoState::Loaded => (InitStatus::Ok, None),
                SoState::Missing => (
                    InitStatus::FailSoMissing,
                    Some("libnms.so missing".to_string()),
                ),
                SoState::LoadFailed => (
                    InitStatus::FailSoLoadFail,
                    Some("libnms.so failed to load".to_string()),
                ),
            }
        };
        PglSsManager {
            config: Some(config),
            status,
            load_error,
            backend,
            device_id: None,
            gaid: None,
            custom_info: BTreeMap::new(),
            report_count: 0,
        }
    }

    /// `getInitStatus()`.
    pub fn init_status(&self) -> InitStatus {
        self.status
    }

    /// `getLoadError()` — `None` models Java `null`.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// True when the internal status word is `INIT_STATUS_OK`, the
    /// gate every operational Java method applies.
    pub fn is_ready(&self) -> bool {
        self.status == InitStatus::Ok
    }

    /// The config this manager was initialised with, if any.
    pub fn config(&self) -> Option<&PglSsConfig> {
        self.config.as_ref()
    }

    /// Direct `meta()` dispatch through this manager's backend
    /// (the native half of `com.pgl.ssdk.ces.a.njss`'s contract).
    pub fn meta(&mut self, code: i32, arg: Option<&MetaValue>) -> Option<MetaValue> {
        self.backend.meta(code, arg)
    }

    /// `getToken()` — `None` (Java `null`) unless ready. Once ready,
    /// the token is produced on the SSDK token path whose native leg
    /// is [`codes::META_303`]; a backend answers it with a string.
    pub fn get_token(&mut self) -> Option<String> {
        if !self.is_ready() {
            return None;
        }
        match self.backend.meta(codes::META_303, None) {
            Some(MetaValue::Str(s)) => Some(s),
            _ => None,
        }
    }

    /// `getSofChara()` — always `None`: the method is a stub returning
    /// `null` in this build (see module docs).
    pub fn get_sof_chara(&self) -> Option<String> {
        None
    }

    /// `getECForBidding()` — always 0 in this build (see module docs).
    pub fn get_ec_for_bidding(&self) -> i64 {
        0
    }

    /// `getFeatureHash(String, byte[])` — `None` unless ready;
    /// otherwise the native [`codes::FEATURE_HASH`] result map.
    pub fn get_feature_hash(
        &mut self,
        _feature: &str,
        payload: &[u8],
    ) -> Option<BTreeMap<String, MetaValue>> {
        if !self.is_ready() {
            return None;
        }
        let arg = MetaValue::Bytes(payload.to_vec());
        match self.backend.meta(codes::FEATURE_HASH, Some(&arg)) {
            Some(MetaValue::Map(m)) => Some(m),
            _ => None,
        }
    }

    /// `reportNow(String, Map)` — no-op unless ready; each accepted
    /// call increments the internal report counter, as the Java field
    /// `c` does. The scene/map payload itself is consumed by the
    /// native/reporting path, which is not recoverable.
    pub fn report_now(&mut self, _scene: &str, _data: &BTreeMap<String, String>) {
        if !self.is_ready() {
            return;
        }
        self.report_count += 1;
    }

    /// How many reports have been accepted (Java field `c`).
    pub fn report_count(&self) -> i32 {
        self.report_count
    }

    /// `checkEventVirtual(MotionEvent)` — touch-event screening hook.
    /// The `MotionEvent` has no Rust equivalent; the port keeps the
    /// call as a documented no-op gate.
    pub fn check_event_virtual(&mut self) {}

    /// `setDeviceId(String)`.
    pub fn set_device_id(&mut self, id: impl Into<String>) {
        self.device_id = Some(id.into());
    }

    /// `setGaid(String)` (Google Advertising ID).
    pub fn set_gaid(&mut self, gaid: impl Into<String>) {
        self.gaid = Some(gaid.into());
    }

    /// The device id set via [`PglSsManager::set_device_id`].
    pub fn device_id(&self) -> Option<&str> {
        self.device_id.as_deref()
    }

    /// The GAID set via [`PglSsManager::set_gaid`].
    pub fn gaid(&self) -> Option<&str> {
        self.gaid.as_deref()
    }

    /// `setCustomInfo(Map)` — merged over the config's custom info in
    /// the original's manager-level store; modelled as replacement of
    /// the manager-level map.
    pub fn set_custom_info(&mut self, info: BTreeMap<String, String>) {
        self.custom_info = info;
    }

    /// The manager-level custom info.
    pub fn custom_info(&self) -> &BTreeMap<String, String> {
        &self.custom_info
    }
}

impl<B: NativeBackend> Default for PglSsManager<B>
where
    B: Default,
{
    fn default() -> Self {
        PglSsManager {
            config: None,
            status: InitStatus::Uninitialized,
            load_error: None,
            backend: B::default(),
            device_id: None,
            gaid: None,
            custom_info: BTreeMap::new(),
            report_count: 0,
        }
    }
}

/// Mirror of `com.pgl.ssdk.ces.out.PglSupport.getBootid()`:
/// `meta(172, null, null)` returned as a string (or `None` for Java
/// `null` / a non-string result).
pub fn get_boot_id<B: NativeBackend>(backend: &mut B) -> Option<String> {
    match backend.meta(codes::BOOT_ID, None) {
        Some(MetaValue::Str(s)) => Some(s),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PglSsConfig;

    #[derive(Default)]
    struct FakeBackend {
        token: Option<String>,
        boot: Option<String>,
        hash: Option<BTreeMap<String, MetaValue>>,
    }

    impl NativeBackend for FakeBackend {
        fn meta(&mut self, code: i32, _arg: Option<&MetaValue>) -> Option<MetaValue> {
            match code {
                codes::META_303 => self.token.clone().map(MetaValue::Str),
                codes::BOOT_ID => self.boot.clone().map(MetaValue::Str),
                codes::FEATURE_HASH => self.hash.clone().map(MetaValue::Map),
                _ => None,
            }
        }
    }

    fn cfg() -> PglSsConfig {
        PglSsConfig::builder().set_app_id("42").build()
    }

    #[test]
    fn init_status_values_are_the_dex_values() {
        assert_eq!(InitStatus::Ok.raw(), 0);
        assert_eq!(InitStatus::Uninitialized.raw(), 1);
        assert_eq!(InitStatus::FailSoMissing.raw(), 2);
        assert_eq!(InitStatus::FailSoLoadFail.raw(), 3);
        assert_eq!(InitStatus::FailContextNull.raw(), 4);
        assert_eq!(REPORT_SCENE_ADSHOW, "AdShow");
    }

    #[test]
    fn init_gates_on_context_and_so() {
        let m = PglSsManager::init(cfg(), false, SoState::Loaded, FakeBackend::default());
        assert_eq!(m.init_status(), InitStatus::FailContextNull);
        let m = PglSsManager::init(cfg(), true, SoState::Missing, FakeBackend::default());
        assert_eq!(m.init_status(), InitStatus::FailSoMissing);
        assert!(m.load_error().is_some());
        let m = PglSsManager::init(cfg(), true, SoState::LoadFailed, FakeBackend::default());
        assert_eq!(m.init_status(), InitStatus::FailSoLoadFail);
        let m = PglSsManager::init(cfg(), true, SoState::Loaded, FakeBackend::default());
        assert_eq!(m.init_status(), InitStatus::Ok);
        assert!(m.is_ready());
    }

    #[test]
    fn unready_manager_returns_nulls() {
        let mut m = PglSsManager::new();
        assert_eq!(m.init_status(), InitStatus::Uninitialized);
        assert_eq!(m.get_token(), None);
        assert_eq!(m.get_feature_hash("f", b"x"), None);
        m.report_now(REPORT_SCENE_ADSHOW, &BTreeMap::new());
        assert_eq!(m.report_count(), 0);
    }

    #[test]
    fn ready_manager_flows() {
        let backend = FakeBackend {
            token: Some("tok-1".to_string()),
            boot: Some("boot-9".to_string()),
            hash: None,
        };
        let mut m = PglSsManager::init(cfg(), true, SoState::Loaded, backend);
        assert_eq!(m.get_token(), Some("tok-1".to_string()));
        assert_eq!(m.get_sof_chara(), None);
        assert_eq!(m.get_ec_for_bidding(), 0);
        m.report_now(REPORT_SCENE_ADSHOW, &BTreeMap::new());
        m.report_now("Other", &BTreeMap::new());
        assert_eq!(m.report_count(), 2);
        m.set_device_id("dev-1");
        m.set_gaid("gaid-1");
        assert_eq!(m.device_id(), Some("dev-1"));
        assert_eq!(m.gaid(), Some("gaid-1"));
    }

    #[test]
    fn boot_id_via_meta_172() {
        let mut b = FakeBackend {
            token: None,
            boot: Some("boot-9".to_string()),
            hash: None,
        };
        assert_eq!(get_boot_id(&mut b), Some("boot-9".to_string()));
        let mut none = FakeBackend::default();
        assert_eq!(get_boot_id(&mut none), None);
    }

    #[test]
    fn feature_hash_via_meta_224() {
        let mut map = BTreeMap::new();
        map.insert("k".to_string(), MetaValue::Int(7));
        let backend = FakeBackend {
            token: None,
            boot: None,
            hash: Some(map),
        };
        let mut m = PglSsManager::init(cfg(), true, SoState::Loaded, backend);
        let got = m.get_feature_hash("feat", &[1, 2, 3]).unwrap();
        assert_eq!(got.get("k"), Some(&MetaValue::Int(7)));
    }
}

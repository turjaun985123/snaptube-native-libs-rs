//! Mirror of `com.pgl.ssdk.ces.out.PglSSConfig` and its `Builder`.
//!
//! Every constant value below was read out of the DEX `static_values`
//! array of the class — they are the original's exact values, not
//! guesses.

use std::collections::BTreeMap;

/// `PglSSConfig.COLLECT_MODE_DEFAULT` — full collection mode.
pub const COLLECT_MODE_DEFAULT: i32 = 0;
/// `PglSSConfig.COLLECT_MODE_ML_MINIMIZE` — minimised collection mode.
pub const COLLECT_MODE_ML_MINIMIZE: i32 = 1;

/// `PglSSConfig.OVREGION_TYPE_VA` — overseas region: Virginia (US).
pub const OVREGION_TYPE_VA: i32 = 1;
/// `PglSSConfig.OVREGION_TYPE_SG` — overseas region: Singapore.
pub const OVREGION_TYPE_SG: i32 = 2;
/// `PglSSConfig.OVREGION_TYPE_UNKNOWN`.
pub const OVREGION_TYPE_UNKNOWN: i32 = 255;

/// `PglSSConfig.CUSTOMINFO_KEY_ADS_URL_BACKUP`.
pub const CUSTOMINFO_KEY_ADS_URL_BACKUP: &str = "key_ads_url_backup";
/// `PglSSConfig.CUSTOMINFO_KEY_ALLOWED_FIELDS`.
pub const CUSTOMINFO_KEY_ALLOWED_FIELDS: &str = "fields_allowed";
/// `PglSSConfig.CUSTOMINFO_KEY_CHECKCLAZZ`.
pub const CUSTOMINFO_KEY_CHECKCLAZZ: &str = "check_clz";
/// `PglSSConfig.CUSTOMINFO_KEY_IPV6`.
pub const CUSTOMINFO_KEY_IPV6: &str = "key_ipv6";
/// `PglSSConfig.CUSTOMINFO_KEY_SEC_CONFIG_STR`.
pub const CUSTOMINFO_KEY_SEC_CONFIG_STR: &str = "sec_config";
/// `PglSSConfig.CUSTOMINFO_KEY_TARGET_IDC`.
pub const CUSTOMINFO_KEY_TARGET_IDC: &str = "target-idc";
/// `PglSSConfig.CUSTOMINFO_KEY_TRANSFER_HOST`.
pub const CUSTOMINFO_KEY_TRANSFER_HOST: &str = "key_transfer_host";

/// Collection mode (`PglSSConfig.getCollectMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CollectMode {
    /// `COLLECT_MODE_DEFAULT` (0).
    #[default]
    Default,
    /// `COLLECT_MODE_ML_MINIMIZE` (1).
    MlMinimize,
    /// Any other value the Java `int` field can hold (the Java API is
    /// a raw `int`; unknown values are preserved, not rejected).
    Other(i32),
}

impl CollectMode {
    /// The raw Java `int` value.
    pub fn raw(self) -> i32 {
        match self {
            CollectMode::Default => COLLECT_MODE_DEFAULT,
            CollectMode::MlMinimize => COLLECT_MODE_ML_MINIMIZE,
            CollectMode::Other(v) => v,
        }
    }

    /// Wrap a raw Java `int`.
    pub fn from_raw(v: i32) -> Self {
        match v {
            COLLECT_MODE_DEFAULT => CollectMode::Default,
            COLLECT_MODE_ML_MINIMIZE => CollectMode::MlMinimize,
            other => CollectMode::Other(other),
        }
    }
}

/// Overseas region type (`PglSSConfig.getOVRegionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OvRegionType {
    /// `OVREGION_TYPE_VA` (1).
    Va,
    /// `OVREGION_TYPE_SG` (2).
    Sg,
    /// `OVREGION_TYPE_UNKNOWN` (255) — also the field's effective
    /// fallback for unrecognised values in the original.
    #[default]
    Unknown,
    /// Any other raw value, preserved as-is.
    Other(i32),
}

impl OvRegionType {
    /// The raw Java `int` value.
    pub fn raw(self) -> i32 {
        match self {
            OvRegionType::Va => OVREGION_TYPE_VA,
            OvRegionType::Sg => OVREGION_TYPE_SG,
            OvRegionType::Unknown => OVREGION_TYPE_UNKNOWN,
            OvRegionType::Other(v) => v,
        }
    }

    /// Wrap a raw Java `int`.
    pub fn from_raw(v: i32) -> Self {
        match v {
            OVREGION_TYPE_VA => OvRegionType::Va,
            OVREGION_TYPE_SG => OvRegionType::Sg,
            OVREGION_TYPE_UNKNOWN => OvRegionType::Unknown,
            other => OvRegionType::Other(other),
        }
    }
}

/// Mirror of `com.pgl.ssdk.ces.out.PglSSConfig`.
///
/// Java field mapping (all private in the original, exposed through
/// getters): `a` = app id, `b` = collect mode, `c` = OV region type,
/// `d` = ad SDK version, `e` = custom-info map, `f` = callback. The
/// callback (`PglSSCallBack`, a single-method interface
/// `reportSoftDecData(String, String)`) is modelled as a plain flag —
/// the Android callback itself has no Rust equivalent.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PglSsConfig {
    app_id: String,
    collect_mode: CollectMode,
    ov_region_type: OvRegionType,
    adsdk_version: String,
    custom_info: BTreeMap<String, String>,
    has_callback: bool,
}

impl PglSsConfig {
    /// Start a [`Builder`], like the Java `PglSSConfig.builder()`.
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// `getAppId()`.
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// `getCollectMode()` (raw Java value).
    pub fn collect_mode(&self) -> CollectMode {
        self.collect_mode
    }

    /// `getOVRegionType()`.
    pub fn ov_region_type(&self) -> OvRegionType {
        self.ov_region_type
    }

    /// `getAdSdkVersion()`.
    pub fn adsdk_version(&self) -> &str {
        &self.adsdk_version
    }

    /// `getCustomInfo()`.
    pub fn custom_info(&self) -> &BTreeMap<String, String> {
        &self.custom_info
    }

    /// `setCustomInfo(Map)` — replaces the whole map, as in Java.
    pub fn set_custom_info(&mut self, info: BTreeMap<String, String>) {
        self.custom_info = info;
    }

    /// Whether a `PglSSCallBack` was set (`getCallBack() != null`).
    pub fn has_callback(&self) -> bool {
        self.has_callback
    }

    /// `setCallBack(PglSSCallBack)` — records presence only.
    pub fn set_has_callback(&mut self, present: bool) {
        self.has_callback = present;
    }
}

/// Mirror of `com.pgl.ssdk.ces.out.PglSSConfig$Builder`
/// (`setAppId`, `setCollectMode`, `setOVRegionType`,
/// `setAdsdkVersion`, `build`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Builder {
    app_id: String,
    collect_mode: CollectMode,
    ov_region_type: OvRegionType,
    adsdk_version: String,
}

impl Builder {
    /// `setAppId(String)`.
    pub fn set_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.app_id = app_id.into();
        self
    }

    /// `setCollectMode(int)`.
    pub fn set_collect_mode(mut self, mode: CollectMode) -> Self {
        self.collect_mode = mode;
        self
    }

    /// `setOVRegionType(int)`.
    pub fn set_ov_region_type(mut self, region: OvRegionType) -> Self {
        self.ov_region_type = region;
        self
    }

    /// `setAdsdkVersion(String)`.
    pub fn set_adsdk_version(mut self, version: impl Into<String>) -> Self {
        self.adsdk_version = version.into();
        self
    }

    /// `build()`.
    pub fn build(self) -> PglSsConfig {
        PglSsConfig {
            app_id: self.app_id,
            collect_mode: self.collect_mode,
            ov_region_type: self.ov_region_type,
            adsdk_version: self.adsdk_version,
            custom_info: BTreeMap::new(),
            has_callback: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_the_dex_values() {
        assert_eq!(COLLECT_MODE_DEFAULT, 0);
        assert_eq!(COLLECT_MODE_ML_MINIMIZE, 1);
        assert_eq!(OVREGION_TYPE_VA, 1);
        assert_eq!(OVREGION_TYPE_SG, 2);
        assert_eq!(OVREGION_TYPE_UNKNOWN, 255);
        assert_eq!(CUSTOMINFO_KEY_CHECKCLAZZ, "check_clz");
        assert_eq!(CUSTOMINFO_KEY_TARGET_IDC, "target-idc");
    }

    #[test]
    fn builder_round_trip() {
        let cfg = PglSsConfig::builder()
            .set_app_id("1234567")
            .set_collect_mode(CollectMode::MlMinimize)
            .set_ov_region_type(OvRegionType::Sg)
            .set_adsdk_version("8.1.0.0")
            .build();
        assert_eq!(cfg.app_id(), "1234567");
        assert_eq!(cfg.collect_mode().raw(), 1);
        assert_eq!(cfg.ov_region_type().raw(), 2);
        assert_eq!(cfg.adsdk_version(), "8.1.0.0");
        assert!(cfg.custom_info().is_empty());
        assert!(!cfg.has_callback());
    }

    #[test]
    fn raw_round_trips_preserve_unknown_values() {
        assert_eq!(CollectMode::from_raw(7).raw(), 7);
        assert_eq!(OvRegionType::from_raw(42).raw(), 42);
        assert_eq!(CollectMode::from_raw(0), CollectMode::Default);
        assert_eq!(OvRegionType::from_raw(255), OvRegionType::Unknown);
    }
}

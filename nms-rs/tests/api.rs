//! Integration tests for the recovered public surface.
//! Written for CI — see README.md ("Verification status").

use std::collections::BTreeMap;

use nms::config::{CollectMode, OvRegionType, PglSsConfig};
use nms::manager::{InitStatus, PglSsManager, SoState, REPORT_SCENE_ADSHOW};
use nms::{base64, codes, endpoint, njss, MetaValue, NativeBackend, UnavailableBackend};

#[derive(Default)]
struct EchoBackend;

impl NativeBackend for EchoBackend {
    fn meta(&mut self, code: i32, arg: Option<&MetaValue>) -> Option<MetaValue> {
        match code {
            codes::BOOT_ID => Some(MetaValue::Str("boot-xyz".to_string())),
            codes::FEATURE_HASH => {
                let mut m = BTreeMap::new();
                m.insert("echo".to_string(), arg.cloned()?);
                Some(MetaValue::Map(m))
            }
            _ => None,
        }
    }
}

#[test]
fn full_public_flow_with_backend() {
    let cfg = PglSsConfig::builder()
        .set_app_id("8025677")
        .set_collect_mode(CollectMode::Default)
        .set_ov_region_type(OvRegionType::Va)
        .set_adsdk_version(endpoint::REPORT_VER)
        .build();
    let mut mgr = PglSsManager::init(cfg, true, SoState::Loaded, EchoBackend);
    assert_eq!(mgr.init_status(), InitStatus::Ok);
    assert_eq!(nms::manager::get_boot_id(&mut EchoBackend), Some("boot-xyz".to_string()));

    let hash = mgr.get_feature_hash("feat", &[9, 9]).expect("hash map");
    assert_eq!(hash.get("echo"), Some(&MetaValue::Bytes(vec![9, 9])));

    mgr.report_now(REPORT_SCENE_ADSHOW, &BTreeMap::new());
    assert_eq!(mgr.report_count(), 1);

    // njss forwards when ready; the manager's EchoBackend answers
    // BOOT_ID with a string.
    assert_eq!(
        njss(&mut mgr, codes::BOOT_ID, None),
        Some(MetaValue::Str("boot-xyz".to_string()))
    );
}

#[test]
fn njss_unavailable_backend() {
    let cfg = PglSsConfig::builder().set_app_id("1").build();
    let mut mgr = PglSsManager::init(cfg, true, SoState::Loaded, UnavailableBackend);
    assert_eq!(njss(&mut mgr, codes::BOOT_ID, None), None);
    assert_eq!(mgr.get_token(), None);
}

#[test]
fn endpoints_and_base64() {
    assert_eq!(
        endpoint::token_path("8025677"),
        "/ssdk/sd/token?os=android&app_id=8025677"
    );
    assert!(endpoint::report_path("1.0").starts_with("/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2"));
    let enc = base64::encode(b"pgl-ssdk");
    assert_eq!(base64::decode(&enc).unwrap(), b"pgl-ssdk".to_vec());
}

#[test]
fn opcode_tables_are_consistent() {
    assert!(codes::is_native_code(codes::BOOT_ID));
    assert!(codes::is_native_code(codes::FEATURE_HASH));
    assert!(!codes::is_native_code(120));
    assert_eq!(codes::java_dispatch(151), Some("w.a()"));
    assert_eq!(codes::java_cases().len(), 36);
}

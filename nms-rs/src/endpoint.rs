//! SSDK endpoint string templates, recovered verbatim from the DEX
//! string pool of `classes3.dex`:
//!
//! * token endpoint fragment: `/ssdk/sd/token?os=android&app_id=`
//! * report endpoint fragment:
//!   `/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2&mode=1&app_ver=`
//!
//! Both are *path + query prefixes* — the host is supplied by the
//! caller's configuration in the original (the Pangle access hosts seen
//! elsewhere in the APK are `api16-access-ttp.tiktokpangle.us` and
//! `api16-access-ttp-b.tiktokpangle.us`), and the app-specific values
//! are appended by the SDK at call time. The builders below reproduce
//! exactly the recovered concatenation shape; no host is baked in.

/// The Pangle ads SDK version embedded in the report path
/// (`ver=8.1.0.0.overseas-rc.2`). This dates the SSDK build bundled in
/// this APK.
pub const REPORT_VER: &str = "8.1.0.0.overseas-rc.2";

/// Token endpoint prefix, up to and including `app_id=`.
pub const TOKEN_PATH_PREFIX: &str = "/ssdk/sd/token?os=android&app_id=";

/// Report endpoint prefix, up to and including `app_ver=`.
pub const REPORT_PATH_PREFIX: &str = "/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2&mode=1&app_ver=";

/// Build the token path for an app id:
/// `/ssdk/sd/token?os=android&app_id=<app_id>`.
pub fn token_path(app_id: &str) -> String {
    let mut s = String::with_capacity(TOKEN_PATH_PREFIX.len() + app_id.len());
    s.push_str(TOKEN_PATH_PREFIX);
    s.push_str(app_id);
    s
}

/// Build the report path for an app version:
/// `/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2&mode=1&app_ver=<app_ver>`.
pub fn report_path(app_ver: &str) -> String {
    let mut s = String::with_capacity(REPORT_PATH_PREFIX.len() + app_ver.len());
    s.push_str(REPORT_PATH_PREFIX);
    s.push_str(app_ver);
    s
}

/// Join a host (no trailing slash) with a path built above.
pub fn full_url(host: &str, path: &str) -> String {
    let mut s = String::with_capacity(host.len() + path.len());
    s.push_str(host.trim_end_matches('/'));
    s.push_str(path);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_path_shape() {
        assert_eq!(
            token_path("1234567"),
            "/ssdk/sd/token?os=android&app_id=1234567"
        );
    }

    #[test]
    fn report_path_shape() {
        assert_eq!(
            report_path("7.58.1"),
            "/ssdk/v2/r?os=0&ver=8.1.0.0.overseas-rc.2&mode=1&app_ver=7.58.1"
        );
        assert_eq!(REPORT_VER, "8.1.0.0.overseas-rc.2");
    }

    #[test]
    fn full_url_joins_once() {
        assert_eq!(
            full_url("https://example.invalid/", &token_path("9")),
            "https://example.invalid/ssdk/sd/token?os=android&app_id=9"
        );
    }
}

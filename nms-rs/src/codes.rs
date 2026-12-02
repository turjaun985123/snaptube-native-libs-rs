//! The `meta()` opcode space, as recovered from the DEX call sites.
//!
//! Two disjoint dispatchers share the integer code space in the Java
//! layer:
//!
//! * **Native codes** — call sites that invoke
//!   `com.pgl.ssdk.ces.a.meta(code, context, arg)` directly. What the
//!   native body does for each code is *not* recoverable (obfuscated
//!   binary, encrypted strings), so these constants are documented with
//!   their exact Java call site and argument shape — nothing more is
//!   claimed.
//! * **Java codes** — the switch inside
//!   `com.pgl.ssdk.ces.b.a(int, Object)`, reached through
//!   `com.pgl.ssdk.ces.a.njss(int, Object)`. Each case calls one
//!   obfuscated collector helper (`com.pgl.ssdk.*`) and returns its
//!   result; those helpers wrap Android framework APIs and have no Rust
//!   equivalent, so they are tabulated here ([`java_dispatch`]) but not
//!   ported.
//!
//! Code ranges observed: native `101..=115`, `152..=153`, `158..=167`,
//! `171..=172`, `223..=224`, `302..=303`; Java `120..=151`, `161`, `163`,
//! `169..=170`, `201..=206`, `236`. The ranges overlap at `161`/`163`,
//! which appear in *both* dispatchers with (presumably) unrelated
//! meanings — the two namespaces are independent.

/// Called from `com.pgl.ssdk.ces.b.b(Context)` during SSDK init,
/// with the string `"1"` as argument (init-sequence setter family
/// `101..=115`, interleaved with Java collector calls whose results are
/// fed back into `meta`). Exact per-code meaning not recoverable.
pub const INIT_101: i32 = 101;
/// See [`INIT_101`].
pub const INIT_102: i32 = 102;
/// Called from `com.pgl.ssdk.ces.b.c(String)`.
pub const SET_103: i32 = 103;
/// Called from `com.pgl.ssdk.ces.b.e(String)`.
pub const SET_104: i32 = 104;
/// See [`INIT_101`].
pub const INIT_105: i32 = 105;
/// See [`INIT_101`].
pub const INIT_106: i32 = 106;
/// See [`INIT_101`].
pub const INIT_107: i32 = 107;
/// See [`INIT_101`].
pub const INIT_108: i32 = 108;
/// See [`INIT_101`].
pub const INIT_109: i32 = 109;
/// See [`INIT_101`].
pub const INIT_110: i32 = 110;
/// Called from `com.pgl.ssdk.ces.b.d(String)`.
pub const SET_111: i32 = 111;
/// See [`INIT_101`].
pub const INIT_114: i32 = 114;
/// See [`INIT_101`].
pub const INIT_115: i32 = 115;
/// See [`INIT_101`].
pub const INIT_152: i32 = 152;
/// See [`INIT_101`].
pub const INIT_153: i32 = 153;
/// Called from `com.pgl.ssdk.v.d()`.
pub const META_158: i32 = 158;
/// Called from `com.pgl.ssdk.ces.b.a(Map)` with the string `"mcc"`.
pub const META_159_MCC: i32 = 159;
/// Called from `com.pgl.ssdk.ab.b(Context)`.
pub const META_160: i32 = 160;
/// Called from `com.pgl.ssdk.ces.b.a(Map)` with the string `"boot"`.
pub const META_165_BOOT: i32 = 165;
/// Called from `com.pgl.ssdk.ces.b.a(Map)` with the string `"mnc"`.
pub const META_166_MNC: i32 = 166;
/// Called from `com.pgl.ssdk.ces.b.a(Map)` with the string `"mcc"`.
pub const META_167_MCC: i32 = 167;
/// Called from `com.pgl.ssdk.y$a.run()` (a scheduled task).
pub const META_171: i32 = 171;
/// The one code whose semantics are fully pinned by its only caller:
/// `com.pgl.ssdk.ces.out.PglSupport.getBootid()` returns
/// `meta(172, null, null)` as a `String` — the device boot id.
pub const BOOT_ID: i32 = 172;
/// Called from `com.pgl.ssdk.ap.a(int, byte[])` with the byte array.
/// (`ap` is one of the SSDK's report/transport helpers.)
/// Workstream-3 recovery: `FUN_001361f4` parses the `byte[]` with
/// the protobuf-style unpack in [`crate::proto`] and returns
/// `Integer(0)` when the parsed field id 3 (message `+0x20`) is
/// zero, `Integer(-1)` otherwise and on any failure — implemented
/// in `recovered::RecoveredBackend`.
pub const META_223: i32 = 223;
/// Backs the public `PglSSManager.getFeatureHash(String, byte[])`:
/// `com.pgl.ssdk.ces.b.a(String, byte[])` returns
/// `meta(224, …)` cast to `Map`. This is the SSDK "feature hash" —
/// a native-computed fingerprint digest map for a named feature and a
/// byte payload.
pub const FEATURE_HASH: i32 = 224;
/// Called from `com.pgl.ssdk.a4.a(byte[])` with the byte array.
/// Workstream-3 recovery: `FUN_00128d68` parses the `byte[]`
/// ([`crate::proto`]), and when field id 3 is zero extracts the
/// token string from the nested message inside field id 6,
/// caches/persists it and returns it as a `String` (or
/// `Integer(0)` when unchanged) — implemented in
/// `recovered::RecoveredBackend`.
pub const META_302: i32 = 302;
/// Called from `com.pgl.ssdk.a4.a()` (whose result is a `String`;
/// `a4` is the SSDK token holder — `reportNow` consults it before
/// reporting). Follow-up audit: `FUN_00128fa8` returns the cached
/// token string (buffer `0x522C8`), loading it from the on-disk
/// cache (`FUN_00129cdc`) when the in-memory cache is empty —
/// implemented in `recovered::RecoveredBackend`.
pub const META_303: i32 = 303;

/// Codes the flattened native dispatch at ELF `0x3A28C` tests for
/// but which have **no recovered Java call site** (follow-up audit,
/// 2026-12-02). Their first dispatch states are known — `154`
/// returns a `Long` integrity bitmask (`FUN_00135c40` after
/// debugger/app-process checks), `155` returns a `Boolean` from a
/// system-property comparison (decrypted literals `"adb"` / `"run"`),
/// `156` returns a `Boolean` from `FUN_0013ecb0`, `157` returns a
/// `String[]` built from decrypted `/sdcard/…` directory lists,
/// `162` returns an `Integer` environment-check bitmask
/// (`FUN_0011f4c0`), `227` converts its `String` argument through
/// `FUN_001358c8` into a heap buffer, `301` enters a dedicated
/// flattened collector at ELF `0x2917C` (permission / serial /
/// version strings), `222` increments a counter and trampolines
/// with the first two elements of an `Object[]` argument, and
/// `200` / `601` reach no distinct work state (reserved/no-op in
/// this build). Workstream 3 (2026-12-02) fully recovered and
/// implemented `154`, `156`, and `162` (exact runtime inputs
/// pinned — see `recovered`); the rest are not implemented — see
/// README.
pub const META_154: i32 = 154;
/// See [`META_154`].
pub const META_155: i32 = 155;
/// See [`META_154`].
pub const META_156: i32 = 156;
/// See [`META_154`].
pub const META_157: i32 = 157;
/// See [`META_154`].
pub const META_162: i32 = 162;
/// See [`META_154`].
pub const META_200: i32 = 200;
/// See [`META_154`].
pub const META_222: i32 = 222;
/// See [`META_154`].
pub const META_227: i32 = 227;
/// See [`META_154`].
pub const META_301: i32 = 301;
/// See [`META_154`].
pub const META_601: i32 = 601;

/// Is `code` tested anywhere in the recovered flattened native
/// dispatch (`FUN_0013a28c`, ELF `0x3A28C`)? This is the native-side
/// set, recovered 2026-12-02; it is a superset of the Java call-site
/// set ([`is_native_code`]) — and it pointedly does **not** contain
/// `110`: that Java-called code has no native branch and falls
/// through the dispatch as a no-op returning `null`.
pub fn native_dispatch_tested(code: i32) -> bool {
    matches!(
        code,
        101 | 102
            | 103
            | 104
            | 105
            | 106
            | 107
            | 108
            | 109
            | 111
            | 114
            | 115
            | 152
            | 153
            | META_154
            | META_155
            | META_156
            | META_157
            | META_158
            | META_159_MCC
            | META_160
            | META_162
            | META_165_BOOT
            | META_166_MNC
            | META_167_MCC
            | META_171
            | BOOT_ID
            | META_200
            | META_222
            | META_223
            | FEATURE_HASH
            | META_227
            | META_301
            | META_302
            | META_303
            | META_601
    )
}

/// Placeholder name kept for readability in older notes: the token the
/// public API returns (`PglSSManager.getToken`) is produced inside
/// `com.pgl.ssdk.ces.b` by a chain that includes the init-sequence
/// codes above; no single "get token" opcode was recovered, so there
/// is deliberately no `GET_TOKEN` constant.
pub const GET_TOKEN_HINT_101: i32 = INIT_101;

/// One Java-implemented dispatch case of
/// `com.pgl.ssdk.ces.b.a(int, Object)`: the collector the case calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JavaCase {
    /// The dispatch code.
    pub code: i32,
    /// The collector invoked, as `class.method` in `com.pgl.ssdk`.
    pub collector: &'static str,
}

/// The recovered Java dispatch table of `com.pgl.ssdk.ces.b.a(int,
/// Object)` (reached via `njss`). Cases not listed here were not
/// present in the recovered bytecode (the switch ends in
/// `return null`). Return types are the collectors' own: mostly
/// `String`, with `Boolean` / `Integer` boxing where noted in the
/// README table.
pub fn java_dispatch(code: i32) -> Option<&'static str> {
    let collector = match code {
        120 => "ac.c()",
        121 => "ad.a()",
        122 => "ad.b()",
        123 => "af.a(Context)",
        124 => "ag.c(Context)",
        125 => "ag.b(Context)",
        126 => "ad.b(Context)",
        128 => "ad.c(Context)",
        129 => "ae.f(Context)",
        130 => "ag.a(Context)",
        133 => "ces.b.a(Object) [internal string conversion]",
        134 => "ak.a(Context).b() -> Object[]",
        135 => "v.g()",
        140 => "al.a(Context).e()",
        141 => "ae.e(Context)",
        142 => "ab.g(Context)",
        143 => "ah.a(Context) -> String[]",
        144 => "al.a(Context).d()",
        145 => "ah.c(Context)",
        146 => "v.c()",
        147 => "ab.j(Context) -> boolean",
        148 => "u.b(Context)",
        149 => "w.a(Context)",
        150 => "x.a(Context) -> int",
        151 => "w.a()",
        161 => "v.h() -> boolean",
        163 => "aj.a()",
        169 => "aa.a(Context) -> boolean",
        170 => "y.b(String) -> int",
        201 => "ad.a(Context)",
        202 => "ad.c()",
        203 => "ab.b()",
        204 => "ae.a(Context) -> int",
        205 => "ab.k(Context) -> int",
        206 => "ah.b(Context)",
        236 => "ax.a(String)",
        _ => return None,
    };
    Some(collector)
}

/// All Java dispatch cases, in code order (for enumeration/tests).
pub fn java_cases() -> Vec<JavaCase> {
    let mut out = Vec::new();
    for code in 100..=240 {
        if let Some(collector) = java_dispatch(code) {
            out.push(JavaCase { code, collector });
        }
    }
    out
}

/// Is `code` one of the recovered *native* `meta()` codes?
pub fn is_native_code(code: i32) -> bool {
    matches!(
        code,
        INIT_101
            | INIT_102
            | SET_103
            | SET_104
            | INIT_105
            | INIT_106
            | INIT_107
            | INIT_108
            | INIT_109
            | INIT_110
            | SET_111
            | INIT_114
            | INIT_115
            | INIT_152
            | INIT_153
            | META_158
            | META_159_MCC
            | META_160
            | META_165_BOOT
            | META_166_MNC
            | META_167_MCC
            | META_171
            | BOOT_ID
            | META_223
            | FEATURE_HASH
            | META_302
            | META_303
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_codes() {
        assert_eq!(BOOT_ID, 172);
        assert_eq!(FEATURE_HASH, 224);
        assert!(is_native_code(BOOT_ID));
        assert!(is_native_code(FEATURE_HASH));
        assert!(!is_native_code(120));
        assert!(!is_native_code(999));
    }

    #[test]
    fn native_dispatch_set() {
        assert!(native_dispatch_tested(BOOT_ID));
        assert!(native_dispatch_tested(META_301));
        assert!(native_dispatch_tested(META_601));
        // Java-called but with no native branch in this build.
        assert!(!native_dispatch_tested(110));
        assert!(!native_dispatch_tested(120));
    }

    #[test]
    fn java_table_spot_checks() {
        assert_eq!(java_dispatch(123), Some("af.a(Context)"));
        assert_eq!(java_dispatch(236), Some("ax.a(String)"));
        assert_eq!(java_dispatch(127), None);
        assert_eq!(java_dispatch(0), None);
        let cases = java_cases();
        assert_eq!(cases.len(), 36);
        assert_eq!(cases[0].code, 120);
        assert_eq!(cases[cases.len() - 1].code, 236);
    }
}

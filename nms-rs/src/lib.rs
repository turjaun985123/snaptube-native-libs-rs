//! # nms — API-level Rust port of `libnms.so`
//!
//! `libnms.so` is the native half of ByteDance's **Pangle SSDK**
//! (`com.pgl.ssdk`, the ad SDK's device-signal / security component) as
//! shipped inside the SnapTube APK. See `README.md` for the full
//! identification evidence trail.
//!
//! The library exports exactly **one** symbol, `JNI_OnLoad`, and registers
//! exactly **one** Java native method:
//!
//! Per-opcode update (2026-12-02 follow-up audit): the flattened
//! `meta()` body at ELF `0x3A28C` *was* recovered — see
//! [`recovered`], which implements the evidence-backed opcodes
//! (argument setters into native globals, the boot-id reader, and
//! the cached-token getter) behind [`NativeBackend`]. Workstream 3
//! (same day) recovered the protobuf-style sub-parser behind
//! opcodes 223/302 ([`proto`]) and pinned the runtime inputs of
//! the bitmask collectors 154/156/162; opcode 224's VM-bytecode
//! composition was lifted by the model emulator and its nested
//! cipher layer transcribed as AES-256-CBC — see [`feature224`],
//! implemented behind injectable device inputs.
//!
//! ```text
//! private static native Object com.pgl.ssdk.ces.a.meta(int code,
//!                                                       android.content.Context ctx,
//!                                                       Object arg)
//! ```
//!
//! Everything the library does is behind that single integer-coded
//! dispatcher. The native body is obfuscated (control-flow flattening and
//! encrypted strings), so per-code native semantics are **not** recoverable
//! statically. This crate therefore ports, faithfully and without
//! fabrication:
//!
//! * the recovered `meta()` opcode constants and their Java call sites
//!   ([`codes`]),
//! * the Java-side public surface that *is* fully recoverable from the DEX:
//!   `PglSSConfig` / `PglSSManager` ([`config`], [`manager`]),
//! * the SSDK endpoint string templates recovered verbatim from the DEX
//!   ([`endpoint`]),
//! * a standard Base64 codec — the binary embeds the standard
//!   `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
//!   alphabet table in `.rodata` ([`base64`]),
//! * a pluggable [`NativeBackend`] standing in for the native dispatcher:
//!   code paths whose behaviour lived only in the obfuscated native body
//!   return `None` through the default backend, exactly as the Java layer
//!   behaves when the `.so` is missing / fails to load.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero dependencies.

#![forbid(unsafe_code)]

pub mod base64;
pub mod codes;
pub mod config;
pub mod endpoint;
pub mod feature224;
pub mod manager;
pub mod proto;
pub mod recovered;

use std::collections::BTreeMap;

/// File name of the original shared object (its ELF `SONAME` is identical).
pub const SONAME: &str = "libnms.so";

/// The name the Java layer passes to its `.so` loader:
/// `com.pgl.ssdk.ces.b`'s factory calls
/// `com.pgl.ssdk.av.b(context, "nms")` with this exact string.
pub const LOAD_NAME: &str = "nms";

/// Version string embedded in the native binary:
/// `0.6.11.30.08 by CZL` (with a second tag `by lizhi.czl` next to it).
/// This is the SSDK native build version, *not* the Pangle ads SDK
/// version (that one, `8.1.0.0.overseas-rc.2`, appears in the report
/// endpoint — see [`endpoint`]).
pub const NATIVE_VERSION: &str = "0.6.11.30.08";

/// The only JNI class in the library: the plaintext string
/// `com.pgl.ssdk.ces.a` sits in `.rodata` (vaddr `0xb502`), and
/// `JNI_OnLoad` registers `meta` on it via `RegisterNatives`.
pub const JNI_CLASS: &str = "com.pgl.ssdk.ces.a";

/// Signature of the single registered native method, in JNI form.
pub const META_SIGNATURE: &str = "(ILandroid/content/Context;Ljava/lang/Object;)Ljava/lang/Object;";

/// A value crossing the `meta()` boundary, mirroring the Java `Object`
/// argument / return. The Java call sites pass and receive exactly these
/// shapes: `String`, boxed `Integer` / `Long` / `Boolean`, `byte[]`,
/// `String[]`, and `Map<String, Object>` (the feature-hash result).
#[derive(Debug, Clone, PartialEq)]
pub enum MetaValue {
    /// Java `String`.
    Str(String),
    /// Java boxed `Integer`.
    Int(i32),
    /// Java boxed `Long`.
    Long(i64),
    /// Java boxed `Boolean`.
    Bool(bool),
    /// Java `byte[]`.
    Bytes(Vec<u8>),
    /// Java `String[]`.
    StrList(Vec<String>),
    /// Java `Map<String, Object>` (used by `getFeatureHash`).
    Map(BTreeMap<String, MetaValue>),
    /// Java `Object[]` — the shape the native opcode-224 program
    /// actually receives (`[String, byte[]]`, read back with
    /// `GetObjectArrayElement`; see [`feature224`]).
    ObjectArray(Vec<MetaValue>),
}

impl From<&str> for MetaValue {
    fn from(v: &str) -> Self {
        MetaValue::Str(v.to_string())
    }
}

impl From<String> for MetaValue {
    fn from(v: String) -> Self {
        MetaValue::Str(v)
    }
}

impl From<i32> for MetaValue {
    fn from(v: i32) -> Self {
        MetaValue::Int(v)
    }
}

impl From<i64> for MetaValue {
    fn from(v: i64) -> Self {
        MetaValue::Long(v)
    }
}

impl From<bool> for MetaValue {
    fn from(v: bool) -> Self {
        MetaValue::Bool(v)
    }
}

impl From<Vec<u8>> for MetaValue {
    fn from(v: Vec<u8>) -> Self {
        MetaValue::Bytes(v)
    }
}

/// Stand-in for the native `meta()` body.
///
/// In the original, `meta(code, context, arg)` runs inside the obfuscated
/// native library and returns a Java `Object` (or `null`). A backend
/// returns `None` for `null` — which is also what every Java caller
/// observes for codes the native side does not implement, and for *all*
/// codes when the library failed to load.
pub trait NativeBackend {
    /// Dispatch one `meta()` call. `code` is one of [`codes`]; `arg` is
    /// the Java `Object` argument (the `Context` parameter has no Rust
    /// equivalent and is not modelled).
    fn meta(&mut self, code: i32, arg: Option<&MetaValue>) -> Option<MetaValue>;
}

/// The default backend: no native library, so every call returns `None`
/// (Java `null`), matching the original's behaviour when `libnms.so` is
/// missing or fails to load (`INIT_STATUS_FAIL_SO_MISSING` /
/// `INIT_STATUS_FAIL_SO_LOADFAIL` in the Java layer).
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableBackend;

impl NativeBackend for UnavailableBackend {
    fn meta(&mut self, _code: i32, _arg: Option<&MetaValue>) -> Option<MetaValue> {
        None
    }
}

/// Mirror of the Java entry point `com.pgl.ssdk.ces.a.njss(int, Object)`.
///
/// Recovered bytecode behaviour: `njss` looks up the singleton
/// `com.pgl.ssdk.ces.b` instance; if there is none (SSDK not
/// initialised) it returns `null` without touching native code,
/// otherwise it forwards to that instance's own dispatcher. In this port
/// the "instance" is a [`manager::PglSsManager`]: an uninitialised
/// manager yields `None`, an initialised one forwards the call to its
/// backend's `meta()` (the native-implemented opcode range — the
/// Java-implemented range of `ces.b.a(int, Object)` is a device-signal
/// collector switch whose Android APIs have no Rust equivalent and which
/// is documented, not ported; see `README.md`).
pub fn njss<B: NativeBackend>(
    manager: &mut manager::PglSsManager<B>,
    code: i32,
    arg: Option<&MetaValue>,
) -> Option<MetaValue> {
    if !manager.is_ready() {
        return None;
    }
    manager.meta(code, arg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_constants_match_the_binary() {
        assert_eq!(SONAME, "libnms.so");
        assert_eq!(LOAD_NAME, "nms");
        assert_eq!(NATIVE_VERSION, "0.6.11.30.08");
        assert_eq!(JNI_CLASS, "com.pgl.ssdk.ces.a");
        assert_eq!(
            META_SIGNATURE,
            "(ILandroid/content/Context;Ljava/lang/Object;)Ljava/lang/Object;"
        );
    }

    #[test]
    fn unavailable_backend_is_all_null() {
        let mut b = UnavailableBackend;
        assert_eq!(b.meta(codes::GET_TOKEN_HINT_101, None), None);
        assert_eq!(
            b.meta(codes::FEATURE_HASH, Some(&MetaValue::from("x"))),
            None
        );
    }

    #[test]
    fn njss_on_uninitialised_manager_is_null() {
        let mut m = manager::PglSsManager::new();
        assert_eq!(njss(&mut m, codes::BOOT_ID, None), None);
    }
}

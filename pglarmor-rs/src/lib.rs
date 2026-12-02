//! # pglarmor — port of the recovered surface of `libpglarmor.so`
//!
//! Static reverse engineering of the arm64 `libpglarmor.so` (68,776 bytes)
//! shipped in the SnapTube APK found exactly **one** JNI export:
//!
//! ```text
//! Java_com_bytedance_sdk_component_pglcrypt_PglCryptUtils_bc  @ 0x3564 (68 bytes)
//! ```
//!
//! It backs the Java method
//! `com.bytedance.sdk.component.pglcrypt.PglCryptUtils.bc(int, byte[]) : byte[]`
//! (descriptor `(I[B)[B`, `public static native`), the native half of
//! ByteDance Pangle's "cypher 4" payload encryption used for ad / app-log
//! JSON (see the crate README for the full RE report and evidence).
//!
//! ## What is implemented here
//!
//! * The `bc` dispatch semantics exactly as recovered from the 68-byte JNI
//!   shim: op code [`OP_ENCRYPT`] (1010) and [`OP_DECRYPT`] (1011) are the
//!   only recognised codes; anything else makes the original return `null`,
//!   modelled here as [`BcError::UnknownOpCode`].
//! * The native XOR string codec (internal helper at `0x3334` in the
//!   original) — fully recovered, see [`xor_decode`]. Its one observed use,
//!   decoding the path `/dev/urandom`, is included as a worked vector.
//! * The result-code constants and JSON keys of the Java wrapper class
//!   `PglCryptUtils`, and the wrapper's error-mapping logic for the
//!   byte-level encrypt entry point ([`cypher4_encrypt_bytes`]).
//! * A small standard-alphabet Base64 codec matching the two
//!   `android.util.Base64` modes the Java wrapper uses (decode with flags
//!   `0`, encode with flag `2` = `NO_WRAP`).
//!
//! ## What is explicitly NOT implemented
//!
//! The two core transforms behind op codes 1010 / 1011 (entry stubs at
//! `0x35a8` and `0x3ea8`) run as programs on a custom bytecode VM
//! (interpreter at `0x4460`). The native cryptographic core those
//! programs call — a TEA-variant CBC layer with a sample-table
//! post-XOR and a 32-byte key/IV trailer (helper at `0x3720`), plus
//! AES-CTR and a repeating-XOR helper — was recovered in full by a
//! second RE pass (see §4b of the crate README), but the VM-bytecode
//! composition that wires the helpers into `bc` (call order,
//! padding, AES placement, decrypt-side TEA inversion) is
//! definitively not recoverable by static analysis, for the
//! itemised reasons in README §4b.4. The transforms are **never
//! faked**: [`bc`] returns [`BcError::UnsupportedCoreTransform`]
//! for both op codes. The gzip stage of the Java string pipeline is
//! likewise out of scope (it is plain `java.util.zip` on the Java
//! side, and this crate is zero-dependency).
//!
//! Verification status: **UNVERIFIED — awaiting CI.** The tests shipped
//! with this crate were written but not run locally.

#![forbid(unsafe_code)]

pub mod base64;
pub mod xor;

pub use xor::xor_decode;

/// Op code passed to `bc` for encryption (Java: `bc(1010, data)` from
/// `PglCryptUtils.cypher4Encrypt`). Hex `0x3F2` in the native dispatch.
pub const OP_ENCRYPT: i32 = 1010;

/// Op code passed to `bc` for decryption (Java: `bc(1011, data)` from
/// `PglCryptUtils.cypher4Decrypt`). Hex `0x3F3` in the native dispatch.
pub const OP_DECRYPT: i32 = 1011;

/// The "cypher version" of this scheme. The Java class carries
/// `CYPHER_VERSION = 4`, writes it into the output JSON under
/// [`KEY_CYPHER`], and the JNI wrappers pass the literal `4` as the fourth
/// argument to both native core transforms.
pub const CYPHER_VERSION: i32 = 4;

/// JSON key under which the encrypted message is stored
/// (Java field `KEY_MESSAGE`).
pub const KEY_MESSAGE: &str = "message";

/// JSON key under which the cypher version is stored
/// (Java field `KEY_CYPHER` — note the original's spelling).
pub const KEY_CYPHER: &str = "cypher";

// Result codes of the Java wrapper `PglCryptUtils` (its `public static
// final int` fields, recovered from the dex). The public methods return
// `android.util.Pair<Integer, T>` whose first element is one of these.

/// `CRYPT_OK` — operation succeeded.
pub const CRYPT_OK: i32 = 0;
/// `LOAD_SO_FAILED` — `System.loadLibrary("pglarmor")` failed, so the
/// native side is unavailable.
pub const LOAD_SO_FAILED: i32 = 501;
/// `INPUT_INVALID` — null or empty input.
pub const INPUT_INVALID: i32 = 502;
/// `COMPRESS_FAILED` — the gzip stage of the Java pipeline failed or
/// produced an empty result.
pub const COMPRESS_FAILED: i32 = 503;
/// `BASE64_FAILED` — Base64 encode/decode stage failed or was empty.
pub const BASE64_FAILED: i32 = 504;
/// `ENCRYPT_FAILED` — `bc(1010, …)` returned null or threw.
pub const ENCRYPT_FAILED: i32 = 505;
/// `DECRYPT_FAILED` — `bc(1011, …)` returned null or threw.
pub const DECRYPT_FAILED: i32 = 506;
/// `UNKNOWN_ERR` — the wrapper itself returned an unexpected null.
pub const UNKNOWN_ERR: i32 = 507;

/// Errors of the native-level [`bc`] entry point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BcError {
    /// The op code was neither [`OP_ENCRYPT`] nor [`OP_DECRYPT`].
    /// The original JNI shim returns `null` (a null `jbyteArray`) in this
    /// case without touching the input; the Java wrapper maps a null
    /// result to [`ENCRYPT_FAILED`] / [`DECRYPT_FAILED`].
    UnknownOpCode(i32),
    /// The op code is valid, but the VM-bytecode composition behind
    /// it was not recovered by static analysis (the native helpers
    /// it calls were recovered — see README §4b) and the transform
    /// is not reimplemented. `op` is the op code that was requested.
    UnsupportedCoreTransform { op: i32 },
}

impl std::fmt::Display for BcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BcError::UnknownOpCode(code) => {
                write!(f, "unknown bc op code {code} (native returns null)")
            }
            BcError::UnsupportedCoreTransform { op } => {
                write!(
                    f,
                    "bc op code {op}: core transform is obfuscated in the \
                     original and is not reimplemented"
                )
            }
        }
    }
}

impl std::error::Error for BcError {}

/// The native entry point: `PglCryptUtils.bc(int, byte[]) : byte[]`.
///
/// Dispatch semantics are the recovered ones:
///
/// * `code == 1010` ([`OP_ENCRYPT`]) → native transform at `0x35a8`,
///   called as `transform(input_ptr, input_len, &mut out_len, 4)`,
///   returning a heap buffer the wrapper copies into a new `byte[]`.
/// * `code == 1011` ([`OP_DECRYPT`]) → native transform at `0x3ea8`,
///   same calling convention.
/// * any other code → the original returns `null`.
///
/// Both transforms are bytecode VM programs in the original binary
/// whose composition was not recovered (see the crate README, §4b),
/// so for the two valid op codes this function returns
/// [`BcError::UnsupportedCoreTransform`] rather than fabricating output.
/// The native wrappers also return `null` for a null input array; that
/// case cannot be expressed with a Rust slice and is handled one level
/// up, in the Java-wrapper mirrors (see [`cypher4_encrypt_bytes`]).
pub fn bc(code: i32, _data: &[u8]) -> Result<Vec<u8>, BcError> {
    match code {
        OP_ENCRYPT | OP_DECRYPT => Err(BcError::UnsupportedCoreTransform { op: code }),
        other => Err(BcError::UnknownOpCode(other)),
    }
}

/// Mirror of the Java wrapper method
/// `PglCryptUtils.cypher4Encrypt(byte[]) : Pair<Integer, byte[]>`.
///
/// `so_loaded` models the class's static `euy` flag, which
/// `getInstance()` clears when `System.loadLibrary("pglarmor")` throws.
/// The recovered control flow is:
///
/// 1. library not loaded → `(501, null)` ([`LOAD_SO_FAILED`])
/// 2. input null or empty → `(502, null)` ([`INPUT_INVALID`])
/// 3. `bc(1010, input)` null or throwing → `(505, null)`
///    ([`ENCRYPT_FAILED`])
/// 4. otherwise → `(0, result)` ([`CRYPT_OK`])
///
/// Because the native core transform is unsupported in this port
/// (see [`bc`]), step 3 currently always yields `(505, None)` for
/// non-empty input — the same outward result the Java code produces
/// whenever the native call fails, with the mapping logic itself
/// faithfully reproduced.
pub fn cypher4_encrypt_bytes(so_loaded: bool, input: Option<&[u8]>) -> (i32, Option<Vec<u8>>) {
    if !so_loaded {
        return (LOAD_SO_FAILED, None);
    }
    let data = match input {
        Some(d) if !d.is_empty() => d,
        _ => return (INPUT_INVALID, None),
    };
    match bc(OP_ENCRYPT, data) {
        Ok(out) => (CRYPT_OK, Some(out)),
        Err(_) => (ENCRYPT_FAILED, None),
    }
}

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
//! * **Both core transforms**, recovered by lifting the bytecode-VM
//!   programs behind the entry stubs (README §4c). They are *different*
//!   schemes, not inverses of each other:
//!   - `bc(1010)` (encrypt, client → server): the payload is assembled
//!     into a padded block and encrypted with the TEA-variant CBC core
//!     at `0x3720` (random IV/key, sample-table post-XOR, 32-byte
//!     key/IV trailer), prefixed with the version byte `4`.
//!     See [`tea`].
//!   - `bc(1011)` (decrypt, server → client): the message is
//!     `[0x04] ‖ key-block(32) ‖ body`; the AES key and CTR counter are
//!     a fixed byte permutation of the key block, the body is
//!     reduced-round (Nr = 6) AES-128-CTR, and the plaintext is
//!     PKCS#7-style padded to a multiple of 16. See [`aes`].
//!   - The reconstructed counterparts — [`decrypt_teacbc_message`]
//!     (the server-side inverse of op 1010) and
//!     [`encrypt_aesctr_message`] (the server-side producer of op 1011
//!     messages) — are included for verification and interop testing.
//!     Neither is part of `bc` itself.
//! * The native XOR string codec (internal helper at `0x3334` in the
//!   original) — fully recovered, see [`xor_decode`]. Its one observed use,
//!   decoding the path `/dev/urandom`, is included as a worked vector.
//! * The result-code constants and JSON keys of the Java wrapper class
//!   `PglCryptUtils`, and the wrapper's error-mapping logic for the
//!   byte-level entry points ([`cypher4_encrypt_bytes`],
//!   [`cypher4_decrypt_bytes`]).
//! * A small standard-alphabet Base64 codec matching the two
//!   `android.util.Base64` modes the Java wrapper uses (decode with flags
//!   `0`, encode with flag `2` = `NO_WRAP`).
//!
//! The gzip stage of the Java string pipeline is out of scope (it is
//! plain `java.util.zip` on the Java side, and this crate is
//! zero-dependency).
//!
//! Verification status: **UNVERIFIED — awaiting CI.** The tests shipped
//! with this crate were written but not run locally. The transform
//! implementations were cross-checked against an independent Python
//! model of the recovered VM programs and native cores (kept in
//! `notes/`), including a FIPS-197 anchor for the AES core; no
//! known plaintext/ciphertext pair from the real library exists, so
//! end-to-end equivalence with the shipped binary cannot be proven
//! from static evidence alone.

#![forbid(unsafe_code)]

pub mod aes;
pub mod base64;
pub mod tea;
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
    /// Empty input to op 1010: the native VM program bails out before
    /// allocating anything and the transform returns `null`. (The Java
    /// wrapper rejects empty input earlier, as [`INPUT_INVALID`].)
    EmptyInput,
    /// The input to op 1011 (or to a reconstructed counterpart) is not
    /// a well-formed message: too short for the
    /// `[version ‖ key-block ‖ body]` framing, or its padding is
    /// invalid. The native program performs no such validation — it
    /// would read a garbage length and corrupt its heap buffer — so
    /// this models "not a message this transform can open".
    MalformedInput(&'static str),
    /// The OS randomness source (`/dev/urandom`, the same source the
    /// original reads through its helper at `0xE840`) could not be
    /// read while encrypting.
    RandomnessUnavailable,
}

impl std::fmt::Display for BcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BcError::UnknownOpCode(code) => {
                write!(f, "unknown bc op code {code} (native returns null)")
            }
            BcError::EmptyInput => {
                write!(f, "empty input (native transform returns null)")
            }
            BcError::MalformedInput(why) => {
                write!(f, "malformed input: {why}")
            }
            BcError::RandomnessUnavailable => {
                write!(f, "/dev/urandom could not be read")
            }
        }
    }
}

impl std::error::Error for BcError {}

fn fill_random(buf: &mut [u8]) -> Result<(), BcError> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| BcError::RandomnessUnavailable)?;
    f.read_exact(buf).map_err(|_| BcError::RandomnessUnavailable)
}

/// The `bc(1010)` transform (VM program at `0x21A0`, native core
/// `0x3720`): assemble the block, TEA-CBC-encrypt it, and prefix the
/// version byte. Randomness (IV head, key, sample indices, tail) is
/// drawn from `/dev/urandom`; the original draws the indices from a
/// `time(0)`-seeded libc `rand()`, which is not reproducible and is
/// not part of the wire format — the indices travel in the trailer.
fn bc_encrypt(data: &[u8]) -> Result<Vec<u8>, BcError> {
    if data.is_empty() {
        return Err(BcError::EmptyInput);
    }
    let mut iv_rand4 = [0u8; 4];
    let mut rnd16 = [0u8; 16];
    let mut tail_rand = [0u8; 10];
    let mut index_draws = [0u8; 12];
    fill_random(&mut iv_rand4)?;
    fill_random(&mut rnd16)?;
    fill_random(&mut tail_rand)?;
    fill_random(&mut index_draws)?;

    let block = tea::assemble_block(data, &tail_rand);
    let modulus = block.len().min(0xFF);
    let mut indices = [0u8; 12];
    for (slot, draw) in indices.iter_mut().zip(index_draws.iter()) {
        *slot = (*draw as usize % modulus) as u8;
    }
    let body_trailer = tea::core_encrypt(&block, &iv_rand4, &rnd16, &indices)
        .ok_or(BcError::MalformedInput("assembled block rejected by the core"))?;
    let mut out = Vec::with_capacity(1 + body_trailer.len());
    out.push(CYPHER_VERSION as u8);
    out.extend_from_slice(&body_trailer);
    Ok(out)
}

/// Split a 32-byte key block into the AES key and CTR counter of the
/// `bc(1011)` scheme — a fixed byte permutation recovered from the
/// decrypt VM program at `0x25E0`:
///
/// ```text
/// key = wb[27..32] ‖ wb[0..4]  ‖ wb[7..14]
/// ctr = wb[4..7]   ‖ wb[14..27]
/// ```
fn split_key_block(wb: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    let mut key = [0u8; 16];
    let mut ctr = [0u8; 16];
    key[0..5].copy_from_slice(&wb[27..32]);
    key[5..9].copy_from_slice(&wb[0..4]);
    key[9..16].copy_from_slice(&wb[7..14]);
    ctr[0..3].copy_from_slice(&wb[4..7]);
    ctr[3..16].copy_from_slice(&wb[14..27]);
    (key, ctr)
}

/// Inverse of [`split_key_block`]: interleave a key and counter into
/// a 32-byte key block.
fn join_key_block(key: &[u8; 16], ctr: &[u8; 16]) -> [u8; 32] {
    let mut wb = [0u8; 32];
    wb[27..32].copy_from_slice(&key[0..5]);
    wb[0..4].copy_from_slice(&key[5..9]);
    wb[7..14].copy_from_slice(&key[9..16]);
    wb[4..7].copy_from_slice(&ctr[0..3]);
    wb[14..27].copy_from_slice(&ctr[3..16]);
    wb
}

/// The `bc(1011)` transform (VM program at `0x25E0`): permutation
/// key/CTR extraction, reduced-round AES-128-CTR, PKCS#7-style unpad
/// (the native module-2 helper at `0x2A80` reads the pad length from
/// the last byte and zeroes that many tail bytes).
fn bc_decrypt(data: &[u8]) -> Result<Vec<u8>, BcError> {
    if data.len() < 34 {
        return Err(BcError::MalformedInput(
            "shorter than the [version ‖ key-block(32) ‖ body] framing",
        ));
    }
    let mut wb = [0u8; 32];
    wb.copy_from_slice(&data[1..33]);
    let (key, mut ctr) = split_key_block(&wb);
    let mut body = data[33..].to_vec();
    let cipher = aes::Aes128::new(&key, aes::AES_NR);
    cipher.ctr_xor(&mut ctr, &mut body);
    let pad = *body.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > body.len() {
        return Err(BcError::MalformedInput("invalid padding"));
    }
    body.truncate(body.len() - pad);
    Ok(body)
}

/// The native entry point: `PglCryptUtils.bc(int, byte[]) : byte[]`.
///
/// Dispatch semantics are the recovered ones:
///
/// * `code == 1010` ([`OP_ENCRYPT`]) → native transform at `0x35a8`
///   (TEA-CBC scheme), called as
///   `transform(input_ptr, input_len, &mut out_len, 4)`.
/// * `code == 1011` ([`OP_DECRYPT`]) → native transform at `0x3ea8`
///   (AES-CTR scheme), same calling convention. The two schemes are
///   **not** inverses of each other; see the crate-level docs.
/// * any other code → the original returns `null`, modelled as
///   [`BcError::UnknownOpCode`].
///
/// The native wrappers also return `null` for a null input array; that
/// case cannot be expressed with a Rust slice and is handled one level
/// up, in the Java-wrapper mirrors (see [`cypher4_encrypt_bytes`]).
pub fn bc(code: i32, data: &[u8]) -> Result<Vec<u8>, BcError> {
    match code {
        OP_ENCRYPT => bc_encrypt(data),
        OP_DECRYPT => bc_decrypt(data),
        other => Err(BcError::UnknownOpCode(other)),
    }
}

/// The reconstructed server-side inverse of `bc(1010)`: open a
/// TEA-CBC message produced by the encrypt transform. **Not** what
/// `bc(1011)` does — the shipped client never decrypts these
/// messages; the Pangle server does. Provided so the encrypt side
/// can be verified end to end and so the recovered format is fully
/// usable.
pub fn decrypt_teacbc_message(data: &[u8]) -> Result<Vec<u8>, BcError> {
    if data.len() < 1 + 16 + 32 {
        return Err(BcError::MalformedInput(
            "shorter than the [version ‖ body ‖ trailer(32)] framing",
        ));
    }
    if data[0] != CYPHER_VERSION as u8 {
        return Err(BcError::MalformedInput("unexpected version byte"));
    }
    let (body, trailer) = data[1..].split_at(data.len() - 1 - 32);
    let mut trailer32 = [0u8; 32];
    trailer32.copy_from_slice(trailer);
    let block = tea::core_decrypt(body, &trailer32)
        .ok_or(BcError::MalformedInput("TEA core rejected the body/trailer"))?;
    tea::disassemble_block(&block)
        .map(|payload| payload.to_vec())
        .ok_or(BcError::MalformedInput("assembled block failed its integrity check"))
}

/// The reconstructed server-side producer of `bc(1011)` messages:
/// PKCS#7-pad `plaintext` to a multiple of 16, AES-CTR-encrypt it
/// with `key`/`counter` (reduced-round AES-128), and frame it as
/// `[0x04] ‖ key-block ‖ body` with the key and counter interleaved
/// into the key block by the scheme's fixed permutation. **Not** what
/// `bc(1010)` does — the shipped client never encrypts these
/// messages; the Pangle server does.
pub fn encrypt_aesctr_message(key: &[u8; 16], counter: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let pad = 16 - (plaintext.len() % 16);
    let mut body = plaintext.to_vec();
    body.extend(std::iter::repeat(pad as u8).take(pad));
    let cipher = aes::Aes128::new(key, aes::AES_NR);
    let mut ctr = *counter;
    cipher.ctr_xor(&mut ctr, &mut body);
    let mut out = Vec::with_capacity(1 + 32 + body.len());
    out.push(CYPHER_VERSION as u8);
    out.extend_from_slice(&join_key_block(key, counter));
    out.extend_from_slice(&body);
    out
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

/// Mirror of the Java wrapper method
/// `PglCryptUtils.cypher4Decrypt(byte[]) : Pair<Integer, byte[]>` —
/// the same shape as [`cypher4_encrypt_bytes`], with step 3 mapping a
/// failed `bc(1011, input)` to `(506, null)` ([`DECRYPT_FAILED`]).
pub fn cypher4_decrypt_bytes(so_loaded: bool, input: Option<&[u8]>) -> (i32, Option<Vec<u8>>) {
    if !so_loaded {
        return (LOAD_SO_FAILED, None);
    }
    let data = match input {
        Some(d) if !d.is_empty() => d,
        _ => return (INPUT_INVALID, None),
    };
    match bc(OP_DECRYPT, data) {
        Ok(out) => (CRYPT_OK, Some(out)),
        Err(_) => (DECRYPT_FAILED, None),
    }
}

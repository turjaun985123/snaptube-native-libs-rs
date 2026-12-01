//! The native XOR string codec (internal helper at `0x3334` in
//! `libpglarmor.so`), fully recovered from disassembly:
//!
//! ```c
//! // void xor_decode(const char *src /*x0*/, char *dst /*x1*/,
//! //                 const char *key /*x2*/)
//! //   for (i = 0; key[i] != 0; i++)
//! //       dst[i] = src[i] ^ key[i];
//! ```
//!
//! Properties that follow directly from that loop:
//!
//! * The output length is the length of the *key* up to its first NUL
//!   byte — not the length of the source.
//! * The key is used once, byte for byte; it is **not** repeated
//!   cyclically. (For the one observed call site the key and the
//!   ciphertext are both 12 bytes.)
//! * Encoding and decoding are the same operation.
//!
//! The single observed call site (at `0xE888`, inside the
//! `/dev/urandom` reader at `0xE840`) decodes the path the library reads
//! its randomness from. Both byte strings live in `.rodata`:
//!
//! * ciphertext at `0x2988`: `2D C7 BE B7 1B 5A 1D D8 41 00 3C 40`
//! * key at `0x2998`:        `02 A3 DB C1 34 2F 6F B9 2F 64 53 2D`
//! * plaintext:              `/dev/urandom`
//!
//! Deviation for safety: the original reads `src[i]` for every
//! `key[i] != 0`, even past the end of a shorter source buffer. This
//! port stops at the end of `cipher` instead of reading out of bounds.

/// Ciphertext of the `/dev/urandom` path, `.rodata` at `0x2988`.
pub const URANDOM_CIPHER: [u8; 12] = [
    0x2D, 0xC7, 0xBE, 0xB7, 0x1B, 0x5A, 0x1D, 0xD8, 0x41, 0x00, 0x3C, 0x40,
];

/// XOR key for [`URANDOM_CIPHER`], `.rodata` at `0x2998`.
pub const URANDOM_KEY: [u8; 12] = [
    0x02, 0xA3, 0xDB, 0xC1, 0x34, 0x2F, 0x6F, 0xB9, 0x2F, 0x64, 0x53, 0x2D,
];

/// Decode (or encode — the operation is symmetric) `cipher` with the
/// native semantics described in the module docs: XOR byte-for-byte
/// with `key`, stopping at the key's first NUL byte (or at the end of
/// either slice, whichever comes first).
pub fn xor_decode(cipher: &[u8], key: &[u8]) -> Vec<u8> {
    let key_len = key.iter().position(|&b| b == 0).unwrap_or(key.len());
    let n = key_len.min(cipher.len());
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(cipher[i] ^ key[i]);
    }
    out
}

/// The path the original library decodes with [`xor_decode`] and opens
/// (read-only, retrying on `EINTR`) to obtain random bytes: the string
/// `/dev/urandom`, recovered statically, never observed in plaintext in
/// the binary.
pub fn urandom_path() -> String {
    // The recovered plaintext is pure ASCII, so the lossy conversion
    // cannot actually lose anything; it is used to keep this function
    // total even if the constants above are ever edited.
    String::from_utf8_lossy(&xor_decode(&URANDOM_CIPHER, &URANDOM_KEY)).into_owned()
}

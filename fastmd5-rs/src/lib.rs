//! Pure-Rust port of SnapTube's `libfastmd5_v1.so` — the tiny native
//! accelerator for `com.twmacinta.util.MD5` (the "Fast MD5" library by
//! Timothy W. Macinta, bundled into the SnapTube APK).
//!
//! The `.so` exports exactly one JNI function:
//!
//! ```text
//! Java_com_twmacinta_util_MD5_Transform_1native   @ 0x638, 2768 bytes (arm64)
//! Java:  private native void Transform_native(int[] state, byte[] buffer,
//!                                             int offset, int length)
//! ```
//!
//! Reverse engineering (static only — Capstone disassembly of all 692
//! instructions plus androguard dex analysis of `classes5.dex`) shows the
//! native code is a completely standard RFC 1321 MD5 block transform:
//!
//! * all 64 `K[i] = floor(2^32 * abs(sin(i+1)))` constants are present,
//! * the rotation-amount multiset is exactly the RFC schedule
//!   (each of the 16 amounts occurs 4 times),
//! * the round functions are `F`/`G`/`H`/`I` as specified,
//! * message words are decoded little-endian and the updated state is
//!   added back (feed-forward) and stored into the caller's `int[4]`.
//!
//! The Java side (which this crate also mirrors) supplies the rest of
//! MD5: the initial state, the buffering, and the final padding — all
//! verified standard against the dex bytecode. There is **no deviation**
//! from RFC 1321 anywhere in the library.
//!
//! # Native semantics worth knowing
//!
//! * `Transform_native` processes `floor(length / 64)` whole blocks and
//!   silently ignores a trailing partial block — padding/buffering is
//!   the Java side's job. [`transform_native`] mirrors this exactly.
//! * The native code copies the requested byte region onto the stack
//!   (`alloca`), which is why the Java `Update` never passes it more
//!   than 65536 bytes at a time.
//! * If the library fails to load, the Java class falls back to an
//!   identical pure-Java transform, so the `.so` is purely an
//!   accelerator; this crate is a port of both paths (they agree).
//!
//! # Example
//!
//! ```
//! assert_eq!(fastmd5::md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Number of bytes in an MD5 block.
pub const BLOCK_LEN: usize = 64;
/// Number of bytes in an MD5 digest.
pub const DIGEST_LEN: usize = 16;

/// Per-step rotation amounts, RFC 1321 §3.4.
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, //
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, //
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, //
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// `K[i] = floor(2^32 * abs(sin(i + 1)))`, RFC 1321 §3.4.
///
/// Every one of these 64 values was recovered from the native binary's
/// `mov`/`movk` immediate pairs (63 of them) plus one `mov w8, #-0xa44f`
/// encoding `0xffff_5bb1`, and the multiset matches this table exactly.
const K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, //
    0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501, //
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, //
    0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821, //
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, //
    0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, //
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed, //
    0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, //
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c, //
    0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, //
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05, //
    0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, //
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039, //
    0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1, //
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, //
    0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

/// The RFC 1321 initial chaining state — exactly the values the dex
/// `MD5State.<init>` constructor installs:
/// `{1732584193, -271733879, -1732584194, 271733878}` as signed Java ints.
pub const INITIAL_STATE: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// Decode one 64-byte block into 16 little-endian words.
///
/// Mirrors the Java helper `MD5.a(byte[] buf, int off, int[] out)`
/// (obfuscated name) and the native code's little-endian loads.
///
/// # Panics
/// Panics if `bytes.len() < offset + 64`, like the Java array accesses
/// would throw `ArrayIndexOutOfBoundsException`.
#[must_use]
pub fn decode_block(bytes: &[u8], offset: usize) -> [u32; 16] {
    let mut out = [0u32; 16];
    for (i, word) in out.iter_mut().enumerate() {
        let j = offset + 4 * i;
        *word = u32::from_le_bytes([bytes[j], bytes[j + 1], bytes[j + 2], bytes[j + 3]]);
    }
    out
}

/// Encode state words as little-endian bytes.
///
/// Mirrors the Java helper `MD5.b(int[] state, int length)`: writes the
/// low `length` bytes of the words, little-endian, four bytes per word.
#[must_use]
pub fn encode(state: &[u32], length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (state[i / 4] >> (8 * (i % 4))) as u8;
    }
    out
}

/// Run the 64 MD5 steps over one block and add the result back into
/// `state` (the feed-forward step), exactly as the native transform and
/// the Java fallback transform (`MD5.e`) both do.
///
/// `block` must be exactly 64 bytes.
pub fn transform_block(state: &mut [u32; 4], block: &[u8]) {
    debug_assert_eq!(block.len(), BLOCK_LEN);
    let x = decode_block(block, 0);
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    for i in 0..64 {
        let (f, g) = match i / 16 {
            // F(x,y,z) = (x & y) | (~x & z)
            0 => ((b & c) | (!b & d), i),
            // G(x,y,z) = (x & z) | (y & ~z)
            1 => ((b & d) | (c & !d), (5 * i + 1) % 16),
            // H(x,y,z) = x ^ y ^ z
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            // I(x,y,z) = y ^ (x | ~z)
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(x[g])
                .rotate_left(S[i]),
        );
        a = tmp;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// Exact mirror of the JNI entry point
/// `Java_com_twmacinta_util_MD5_Transform_1native`:
///
/// ```text
/// private native void Transform_native(int[] state, byte[] buffer,
///                                      int offset, int length)
/// ```
///
/// Processes `floor(length / 64)` whole 64-byte blocks starting at
/// `buffer[offset]` and ignores any trailing partial block (the native
/// code checks `length < 64` up front and its block loop runs while a
/// full block remains). For `length < 64` the state is only read and
/// written back unchanged — i.e. this function is a no-op.
///
/// # Panics
/// Panics if `offset + length` exceeds `buffer.len()`. The native code
/// first copies that region with JNI `GetByteArrayRegion`, which throws
/// `ArrayIndexOutOfBoundsException` for an out-of-range region; a panic
/// is the Rust equivalent. Negative Java `int` arguments have no Rust
/// counterpart here — pass `usize` values that came from valid ranges.
pub fn transform_native(state: &mut [u32; 4], buffer: &[u8], offset: usize, length: usize) {
    // Bounds-check the whole region first, like GetByteArrayRegion does,
    // even if length < 64 and nothing ends up being transformed.
    let _ = &buffer[offset..offset + length];
    let blocks = length / BLOCK_LEN;
    for n in 0..blocks {
        let start = offset + n * BLOCK_LEN;
        transform_block(state, &buffer[start..start + BLOCK_LEN]);
    }
}

/// Mirror of the Java `MD5State` class: the chaining `state`, a 64-byte
/// staging `buffer` for a partial block, and the total byte `count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Md5State {
    /// The four chaining words.
    pub state: [u32; 4],
    /// Staging buffer holding the current partial block.
    pub buffer: [u8; BLOCK_LEN],
    /// Total number of bytes fed so far (Java: `long count`).
    pub count: u64,
}

impl Md5State {
    /// A fresh state: RFC 1321 initial values, zero count.
    #[must_use]
    pub fn new() -> Self {
        Md5State {
            state: INITIAL_STATE,
            buffer: [0u8; BLOCK_LEN],
            count: 0,
        }
    }

    /// Number of bytes currently staged in `buffer` (`count % 64`),
    /// matching the Java side's `count & 63` computations.
    #[must_use]
    pub fn buffered(&self) -> usize {
        (self.count % BLOCK_LEN as u64) as usize
    }
}

impl Default for Md5State {
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming MD5 hasher mirroring `com.twmacinta.util.MD5`:
///
/// * [`Md5::update`] ≙ Java `Update(byte[], int offset, int length)`
///   (obfuscated `k`/`h`),
/// * [`Md5::update_byte`] ≙ Java `Update(byte)` (obfuscated `f`),
/// * [`Md5::update_int`] ≙ Java `Update(int)` (obfuscated `g`) — only
///   the low byte of the value is fed,
/// * [`Md5::finalize`] ≙ Java `Final()` (obfuscated `c`) — works on a
///   copy, so the hasher can keep accepting data afterwards,
/// * [`Md5::reset`] ≙ Java `Init()` (obfuscated `d`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Md5 {
    state: Md5State,
}

impl Md5 {
    /// A new hasher with the RFC 1321 initial state.
    #[must_use]
    pub fn new() -> Self {
        Md5 {
            state: Md5State::new(),
        }
    }

    /// Reset to the initial state (Java `Init()`).
    pub fn reset(&mut self) {
        self.state = Md5State::new();
    }

    /// Total number of bytes fed so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.state.count
    }

    /// Feed `data[offset .. offset + length]`, mirroring the Java
    /// `Update(state, buffer, offset, length)` core (`h`):
    ///
    /// 1. a staged partial block is topped up and transformed first,
    /// 2. whole blocks are then transformed straight out of the input
    ///    (the Java native path does this in chunks of at most 65536
    ///    bytes — an implementation detail invisible in the result),
    /// 3. the remaining tail (< 64 bytes) is staged in the buffer.
    ///
    /// # Panics
    /// Panics if `offset + length` exceeds `data.len()` (the Java code
    /// throws `ArrayIndexOutOfBoundsException` in that case).
    pub fn update_range(&mut self, data: &[u8], offset: usize, length: usize) {
        let input = &data[offset..offset + length];
        feed(&mut self.state, input);
    }

    /// Feed a whole slice (Java `Update(byte[])`, obfuscated `i`).
    pub fn update(&mut self, data: &[u8]) {
        self.update_range(data, 0, data.len());
    }

    /// Feed one byte (Java `Update(byte)`, obfuscated `f`).
    pub fn update_byte(&mut self, byte: u8) {
        self.update(&[byte]);
    }

    /// Feed the low byte of `value` (Java `Update(int)`, obfuscated
    /// `g`: `value & 0xff` cast to byte).
    pub fn update_int(&mut self, value: i32) {
        self.update_byte((value & 0xff) as u8);
    }

    /// Compute the digest of everything fed so far, without disturbing
    /// this hasher (Java `Final()` finalises a *copy* of the state and
    /// caches it; the live state keeps accepting updates).
    ///
    /// Padding is the standard RFC 1321 padding the Java code applies:
    /// one `0x80` byte, zero bytes up to position 56 mod 64, then the
    /// message bit length as a 64-bit little-endian integer
    /// (Java: `count << 3` and `count >> 29` as the two words).
    #[must_use]
    pub fn finalize(&self) -> [u8; DIGEST_LEN] {
        let mut copy = self.state.clone();
        let bit_len = copy.count.wrapping_mul(8);
        let rem = copy.buffered();
        let pad_len = if rem < 56 { 56 - rem } else { 120 - rem };
        // Java: Update(copy, PADDING, 0, pad_len) where PADDING is a
        // 64-byte array holding 0x80 followed by zeros; pad_len <= 64
        // always, and Update only ever reads the first pad_len bytes.
        let mut padding = [0u8; BLOCK_LEN];
        padding[0] = 0x80;
        feed(&mut copy, &padding[..pad_len]);
        feed(&mut copy, &bit_len.to_le_bytes());
        debug_assert_eq!(copy.buffered(), 0);
        let encoded = encode(&copy.state, DIGEST_LEN);
        let mut digest = [0u8; DIGEST_LEN];
        digest.copy_from_slice(&encoded);
        digest
    }

    /// The digest as a lowercase hex string (Java `Final()` followed by
    /// the static hex helper `n`).
    #[must_use]
    pub fn finalize_hex(&self) -> String {
        as_hex(&self.finalize())
    }
}

/// Feed bytes into a bare [`Md5State`] (buffering + block transforms,
/// count bookkeeping included). Internal workhorse for padding during
/// finalisation, where the count must advance exactly as `Update`
/// would advance it.
fn feed(st: &mut Md5State, input: &[u8]) {
    let mut pos = 0usize;
    let fill_before = st.buffered();
    st.count = st.count.wrapping_add(input.len() as u64);
    if fill_before > 0 {
        let take = core::cmp::min(BLOCK_LEN - fill_before, input.len());
        st.buffer[fill_before..fill_before + take].copy_from_slice(&input[..take]);
        pos += take;
        if fill_before + take == BLOCK_LEN {
            let block = st.buffer;
            transform_block(&mut st.state, &block);
        }
    }
    while pos + BLOCK_LEN <= input.len() {
        transform_block(&mut st.state, &input[pos..pos + BLOCK_LEN]);
        pos += BLOCK_LEN;
    }
    if pos < input.len() {
        let tail = input.len() - pos;
        st.buffer[..tail].copy_from_slice(&input[pos..]);
    }
}

/// One-shot MD5 digest of `data` (raw 16 bytes).
#[must_use]
pub fn md5(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize()
}

/// One-shot MD5 digest of `data` as a lowercase hex string — the form
/// the app's `MD5.asHex`-style helper (obfuscated static `n`) produces.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    as_hex(&md5(data))
}

/// Lowercase hex encoding, mirroring the Java static helper
/// `MD5.n(byte[])` whose digit table (static field `f`, filled in
/// `<clinit>`) is exactly `"0123456789abcdef"` — lowercase, no
/// separators, high nibble first.
#[must_use]
pub fn as_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_state_matches_dex_constructor() {
        // MD5State.<init>: {1732584193, -271733879, -1732584194, 271733878}
        assert_eq!(
            INITIAL_STATE,
            [
                1732584193u32,
                (-271733879i32) as u32,
                (-1732584194i32) as u32,
                271733878u32
            ]
        );
        assert_eq!(Md5State::new().state, INITIAL_STATE);
    }

    #[test]
    fn decode_is_little_endian() {
        let mut block = [0u8; 64];
        block[0] = 0x78;
        block[1] = 0x56;
        block[2] = 0x34;
        block[3] = 0x12;
        assert_eq!(decode_block(&block, 0)[0], 0x1234_5678);
    }

    #[test]
    fn encode_is_little_endian() {
        assert_eq!(encode(&INITIAL_STATE, 4), vec![0x01, 0x23, 0x45, 0x67]);
        assert_eq!(encode(&[0xdead_beef], 4), vec![0xef, 0xbe, 0xad, 0xde]);
    }

    #[test]
    fn transform_native_ignores_partial_block() {
        let mut state = INITIAL_STATE;
        transform_native(&mut state, b"abc", 0, 3);
        assert_eq!(state, INITIAL_STATE);
        transform_native(&mut state, &[0u8; 63], 0, 63);
        assert_eq!(state, INITIAL_STATE);
    }

    #[test]
    fn as_hex_is_lowercase() {
        assert_eq!(as_hex(&[0xab, 0xcd, 0xef, 0x09]), "abcdef09");
        assert_eq!(as_hex(&[]), "");
    }
}

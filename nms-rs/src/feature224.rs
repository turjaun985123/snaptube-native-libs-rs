//! Opcode `224` — the SSDK feature hash (`PglSSManager.getFeatureHash`).
//!
//! Recovered 2026-12-02 (workstream A). The full evidence chain is in
//! `notes/opcode224.md`; the summary:
//!
//! * The outer VM program (bytecode at ELF `0x10410`, stub
//!   `FUN_001359fc`) takes an `Object[]` arg — element 0 a `String`,
//!   element 1 a `byte[]` — issues raw syscall `402` into a stack
//!   buffer, calls back into Java `njss(0, null)`, computes opcode
//!   154's integrity bitmask ([`crate::recovered::integrity_bitmask_154`]),
//!   derives a hash seed from the secret pair at ELF `0xFE58`
//!   ([`seed_mix_0`]), hashes the String and the `byte[]` with the
//!   wyhash variant `FUN_00135dc0` ([`wyhash_35dc0`]), and assembles
//!   an 81-byte work buffer: byte 0 = 0, bytes 1..9 = hash(String)
//!   little-endian, bytes 9..17 = hash(`byte[]`) little-endian,
//!   bytes 17..21 = the bitmask as a `u32` little-endian, bytes
//!   21..81 zero in the model-emulator trace (see the notes for the
//!   entry-table-loop caveat).
//! * The nested VM program (bytecode at ELF `0xF0E0`, stub
//!   `FUN_0012b15c`) PKCS#7-pads the 81 bytes to 96
//!   (`FUN_0012b0d4`), expands an AES-256 key (`FUN_0012a380` —
//!   **AES key expansion, not a TEA cipher**; the earlier "TEA-family"
//!   label in the README was a misidentification), encrypts in CBC
//!   mode (`FUN_0012ae68` driver over the block cipher
//!   `FUN_0012a97c`), prefixes the 96 ciphertext bytes with the
//!   two-byte header `[3, mode]`, and base64-encodes the resulting
//!   98 bytes (`FUN_0011c214`) into the returned Java `String`.
//!
//! ## Device-supplied inputs ([`DeviceInputs`])
//!
//! Two inputs exist only on a real device and **cannot be conjured
//! by this crate**:
//!
//! * the return value of the Java callback `njss(0, null)`
//!   (`com.pgl.ssdk.ces.a.njss`), which the program converts to a C
//!   string and measures with `strlen`;
//! * the device-state buffer filled by raw syscall `402` via the
//!   trampoline at ELF `0x3DE58`.
//!
//! A third input — the AES key + CBC IV — is passed into the nested
//! program as a single base pointer (its fifth argument): the key
//! expansion reads 32 key bytes at that base and the CBC driver
//! copies its 16 IV bytes from `base + 32`. In the model emulator
//! that base renders as a small integer because the emulator's
//! entry-table loop modelling is incomplete (see notes); the
//! `[key ‖ IV]` layout is the only reading consistent with both
//! call sites' disassembly. The caller supplies all of these via
//! [`DeviceInputs`]; the pipeline below is faithful for **any**
//! supplied inputs.

use crate::base64;
use crate::recovered::integrity_bitmask_154;

/// The 4 `u64` wyhash secret at ELF `0xFE58` (read from the binary;
/// the first pair is cross-checked by the seed-mix value the model
/// emulator produces, `0xaea90da43358e0f0`).
pub const WYHASH_SECRET: [u64; 4] = [
    0xac63_1d3a_c995_56c3,
    0xe4d1_3617_5659_6399,
    0x5cac_8d74_5569_7465,
    0x474b_8d99_99b1_3a1d,
];

/// Inputs that only exist on a real device (see module docs). The
/// native program obtains them from the Java `njss(0, null)`
/// callback, the syscall-402 device-state buffer, and its own
/// entry-table key material; a Rust caller must supply equivalents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInputs {
    /// Return value of the Java callback `njss(0, null)`, converted
    /// by the program to a C string and measured with `strlen`.
    /// `None` models a `null` Java return. In the model-emulator
    /// trace this value does not flow into bytes 0..21 of the work
    /// buffer; it is carried here because the native program
    /// unconditionally performs the callback.
    pub njss_result: Option<String>,
    /// Contents of the device-state buffer that raw syscall `402`
    /// fills via the trampoline at ELF `0x3DE58`. The program
    /// issues the syscall unconditionally; in the model-emulator
    /// trace its contents do not flow into bytes 0..21 of the work
    /// buffer.
    pub syscall402_buffer: Vec<u8>,
    /// AES key material base: bytes `0..32` are the AES-256 key fed
    /// to `FUN_0012a380`, bytes `32..48` are the CBC IV the driver
    /// `FUN_0012ae68` copies from `base + 32`.
    pub key_iv: [u8; 48],
    /// Second header byte of the nested program's output
    /// (`[3, mode, ciphertext…]`): the nested stub's byte argument,
    /// which the outer program loads from its entry table. The
    /// model-emulator trace observes `0` for opcode 224.
    pub mode_byte: u8,
}

impl Default for DeviceInputs {
    fn default() -> Self {
        DeviceInputs {
            njss_result: None,
            syscall402_buffer: Vec::new(),
            key_iv: [0u8; 48],
            mode_byte: 0,
        }
    }
}

// ------------------------------------------------------------------
// wyhash variant (FUN_00135dc0, seed mixer FUN_00135d40, mum/mix
// FUN_0013db38 / FUN_0013da44) — transcribed from the disassembly
// via the model emulator in `notes/vm_emu.py` (`hash_35dc0`), whose
// outputs match this implementation on the traced inputs.

fn mum(a: u64, b: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_mul(b as u128);
    (t as u64, (t >> 64) as u64)
}

fn mix(a: u64, b: u64) -> u64 {
    let (lo, hi) = mum(a, b);
    lo ^ hi
}

/// `FUN_00135d40(0)`: `mix(secret[0], secret[1] ^ secret[0])` over
/// the pair at ELF `0xFE58`. The model emulator produces
/// `0xaea90da43358e0f0` for this value.
pub fn seed_mix_0() -> u64 {
    let (p0, p1) = (WYHASH_SECRET[0], WYHASH_SECRET[1]);
    mix(p0, p1 ^ p0)
}

fn wyr8(data: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(data[i..i + 8].try_into().unwrap())
}

fn wyr4(data: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(data[i..i + 4].try_into().unwrap())
}

/// The keyed hash `FUN_00135dc0(data, seed_in, secret = 0xFE58)`:
/// `seed ^= mix(secret[0] ^ seed, secret[1])`, wyhash `_wyr3` /
/// `_wyr4` small reads, the 48/16-byte main loops, and the final
/// `mix((lo ^ len) ^ secret[0], secret[1] ^ hi)` over
/// `mum(a ^ secret[1], b ^ seed)`.
pub fn wyhash_35dc0(data: &[u8], seed_in: u64) -> u64 {
    let sec = WYHASH_SECRET;
    let mut seed = seed_in ^ mix(sec[0] ^ seed_in, sec[1]);
    let len = data.len();
    let (a, b);
    if len == 0 {
        a = 0;
        b = 0;
    } else if len < 4 {
        a = ((data[0] as u64) << 16)
            | ((data[len >> 1] as u64) << 8)
            | (data[len - 1] as u64);
        b = 0;
    } else if len <= 16 {
        let sh = (len >> 3) << 2;
        a = ((wyr4(data, 0) as u64) << 32) | (wyr4(data, sh) as u64);
        b = ((wyr4(data, len - 4) as u64) << 32) | (wyr4(data, len - 4 - sh) as u64);
    } else {
        let mut p = 0usize;
        let mut rem = len;
        if rem > 48 {
            let mut see1 = seed;
            let mut see2 = seed;
            while rem > 48 {
                seed = mix(wyr8(data, p) ^ sec[1], wyr8(data, p + 8) ^ seed);
                see1 = mix(wyr8(data, p + 16) ^ sec[2], wyr8(data, p + 24) ^ see1);
                see2 = mix(wyr8(data, p + 32) ^ sec[3], wyr8(data, p + 40) ^ see2);
                p += 48;
                rem -= 48;
            }
            seed ^= see1 ^ see2;
        }
        while rem > 16 {
            seed = mix(wyr8(data, p) ^ sec[1], wyr8(data, p + 8) ^ seed);
            p += 16;
            rem -= 16;
        }
        a = wyr8(data, p + rem - 16);
        b = wyr8(data, p + rem - 8);
    }
    let (lo, hi) = mum(a ^ sec[1], b ^ seed);
    mix((lo ^ (len as u64)) ^ sec[0], sec[1] ^ hi)
}

// ------------------------------------------------------------------
// AES (FUN_0012a380 key expansion, FUN_0012a97c block cipher,
// FUN_0012ae68 CBC driver) — transcribed instruction-by-instruction
// from the AArch64 disassembly; see `notes/opcode224.md` for the
// cross-check. The S-box is generated algorithmically (GF(2^8)
// inversion + the AES affine transform) and equals the binary's
// table at ELF `0xE64E`, whose first bytes are
// `63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76`.

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r: u8 = 0;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = (a << 1) ^ (if a & 0x80 != 0 { 0x1b } else { 0 });
        b >>= 1;
    }
    r
}

fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    for i in 0..256usize {
        let x = if i == 0 {
            0
        } else {
            (1..=255u8).find(|&j| gf_mul(i as u8, j) == 1).unwrap()
        };
        let mut s = x;
        for rot in 1..=4u32 {
            s ^= x.rotate_left(rot);
        }
        sbox[i] = s ^ 0x63;
    }
    sbox
}

/// `FUN_0012a324`: SubWord — the S-box applied to each byte of a
/// big-endian-domain word.
fn sub_word(sbox: &[u8; 256], w: u32) -> u32 {
    ((sbox[(w >> 24) as usize & 0xff] as u32) << 24)
        | ((sbox[(w >> 16) as usize & 0xff] as u32) << 16)
        | ((sbox[(w >> 8) as usize & 0xff] as u32) << 8)
        | (sbox[w as usize & 0xff] as u32)
}

/// Round constants from the table at ELF `0xE750`, in the
/// big-endian-word domain the expansion works in (the table stores
/// `1, 2, 4, …, 0x80, 0x1b, 0x36` as big-endian `u32`s; index
/// `(i - 1) / Nk` in the pseudocode is `i / Nk - 1` here).
const RCON_BE: [u32; 10] = [
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
    0x8000_0000,
    0x1b00_0000,
    0x3600_0000,
];

/// `FUN_0012a380(key, out, bits)`: AES key expansion. The key words
/// are `rev`-loaded (big-endian domain); for `i` in `Nk..Nw`:
/// `t = w[i-1]`; if `i % Nk == 0`, `t = SubWord(RotWord(t)) ^
/// Rcon[i/Nk - 1]` (disassembly: `ror w0, #0x18` before the
/// `FUN_0012a324` call, Rcon loaded from ELF `0xE750` at index
/// `(i - 1) / Nk`); else if `Nk == 8 && i % Nk == 4` (the
/// disassembly's `cmp remainder, #4` gated by the flag that is set
/// only for 256-bit keys), `t = SubWord(t)`; `w[i] = w[i-Nk] ^ t`.
/// `Nk`/`Nw` are 4/44, 6/52, 8/60 for 128/192/256 bits; any other
/// bit count makes the original return without writing.
pub fn aes_expand_key(key: &[u8], bits: u32) -> Option<Vec<u8>> {
    let (nk, nw) = match bits {
        128 => (4usize, 44usize),
        192 => (6, 52),
        256 => (8, 60),
        _ => return None,
    };
    if key.len() < nk * 4 {
        return None;
    }
    let sbox = build_sbox();
    let mut w: Vec<u32> = (0..nk)
        .map(|i| u32::from_be_bytes(key[4 * i..4 * i + 4].try_into().unwrap()))
        .collect();
    for i in nk..nw {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = sub_word(&sbox, t.rotate_left(8)) ^ RCON_BE[i / nk - 1];
        } else if nk == 8 && i % nk == 4 {
            t = sub_word(&sbox, t);
        }
        w.push(w[i - nk] ^ t);
    }
    let mut out = Vec::with_capacity(nw * 4);
    for word in w {
        out.extend_from_slice(&word.to_be_bytes());
    }
    Some(out)
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8]) {
    // FUN_0012a4f4: state byte (col*4 + row) ^= round-key word byte.
    for i in 0..16 {
        state[i] ^= round_key[i];
    }
}

fn sub_bytes(sbox: &[u8; 256], state: &mut [u8; 16]) {
    // FUN_0012a5c8.
    for b in state.iter_mut() {
        *b = sbox[*b as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    // The permutation FUN_0012a97c applies between SubBytes and
    // MixColumns (column-major state, index = col*4 + row).
    let old = *state;
    for r in 0..4 {
        for c in 0..4 {
            state[c * 4 + r] = old[((c + r) % 4) * 4 + r];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    // FUN_0012a754: per column, {02,03,01,01} circulant over
    // GF(2^8) (its tables at ELF 0xE78C hold {x, 2x, 3x} at stride 6).
    for c in 0..4 {
        let a = [
            state[4 * c],
            state[4 * c + 1],
            state[4 * c + 2],
            state[4 * c + 3],
        ];
        state[4 * c] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
        state[4 * c + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
        state[4 * c + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
        state[4 * c + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
    }
}

/// `FUN_0012a97c(block, out, expanded_key, bits)`: one AES block —
/// initial AddRoundKey, `Nr - 1` full rounds (SubBytes, ShiftRows,
/// MixColumns, AddRoundKey), and a final round without MixColumns.
/// `Nr` is 10/12/14 for 128/192/256 bits (the decompilation's final
/// AddRoundKey offsets are `+0xA0` / `+0xC0` / `+0xE0`).
pub fn aes_encrypt_block(block: &[u8; 16], expanded: &[u8], bits: u32) -> [u8; 16] {
    let nr = match bits {
        128 => 10,
        192 => 12,
        256 => 14,
        _ => 0,
    };
    let sbox = build_sbox();
    let mut state = *block;
    add_round_key(&mut state, &expanded[0..16]);
    for round in 1..nr {
        sub_bytes(&sbox, &mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, &expanded[16 * round..16 * round + 16]);
    }
    sub_bytes(&sbox, &mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &expanded[16 * nr..16 * nr + 16]);
    state
}

/// `FUN_0012ae68(in, len, out, expanded_key, bits, iv)`: AES-CBC
/// encryption. Returns `None` when `len % 16 != 0` (the driver
/// returns 0 without writing). The chaining value starts as a copy
/// of the 16 IV bytes; each block is XORed with the chain, encrypted
/// with `FUN_0012a97c`, written out, and becomes the next chain.
pub fn aes_cbc_encrypt(
    data: &[u8],
    expanded: &[u8],
    bits: u32,
    iv: &[u8; 16],
) -> Option<Vec<u8>> {
    if data.len() % 16 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut chain = *iv;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ chain[i];
        }
        let ct = aes_encrypt_block(&block, expanded, bits);
        out.extend_from_slice(&ct);
        chain = ct;
    }
    Some(out)
}

/// `FUN_0012b0d4(buf, len, &out)`: PKCS#7-style padding to a
/// multiple of 16 — `pad = 0x10 - (len & 0xf)` bytes of value `pad`
/// appended (81 → 96 with fifteen `0x0f` bytes). (The original also
/// writes one trailing zero byte past the padded length into its
/// `len + pad + 1` allocation; that byte is not part of the
/// returned length and is not encrypted.)
pub fn pkcs7_pad_2b0d4(data: &[u8]) -> Vec<u8> {
    let pad = 0x10 - (data.len() & 0xf);
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    out
}

/// The 81-byte work buffer the outer program assembles on its VM
/// stack (zero-filled, then three copies — model-emulator trace,
/// see module docs): hash(String) at `1..9`, hash(`byte[]`) at
/// `9..17`, the integrity bitmask as `u32` at `17..21`.
pub fn work_buffer_224(input: &str, payload: &[u8], integrity_slots: &[i64; 16]) -> [u8; 81] {
    let seed = seed_mix_0();
    let h1 = wyhash_35dc0(input.as_bytes(), seed);
    let h2 = wyhash_35dc0(payload, seed);
    let bitmask = integrity_bitmask_154(integrity_slots);
    let mut wb = [0u8; 81];
    wb[1..9].copy_from_slice(&h1.to_le_bytes());
    wb[9..17].copy_from_slice(&h2.to_le_bytes());
    wb[17..21].copy_from_slice(&(bitmask as u32).to_le_bytes());
    wb
}

/// The complete opcode-224 pipeline: work buffer → PKCS#7 pad to
/// 96 bytes → AES-256 key expansion (`key_iv[0..32]`) → CBC encrypt
/// (IV `key_iv[32..48]`) → `[3, mode_byte]` header → base64. The
/// result is the Java `String` the native code stores into the
/// call's return slot. Faithful for any supplied [`DeviceInputs`];
/// the crate cannot conjure the device-only inputs (see module
/// docs).
pub fn feature_hash_224(
    input: &str,
    payload: &[u8],
    integrity_slots: &[i64; 16],
    device: &DeviceInputs,
) -> String {
    let wb = work_buffer_224(input, payload, integrity_slots);
    let padded = pkcs7_pad_2b0d4(&wb);
    let expanded = aes_expand_key(&device.key_iv[0..32], 256)
        .expect("256 is a supported key size");
    let iv: [u8; 16] = device.key_iv[32..48].try_into().unwrap();
    let ct = aes_cbc_encrypt(&padded, &expanded, 256, &iv)
        .expect("padded length is a multiple of 16");
    let mut out = Vec::with_capacity(2 + ct.len());
    out.push(3);
    out.push(device.mode_byte);
    out.extend_from_slice(&ct);
    base64::encode(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovered::INTEGRITY_EXPECTED_154;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sbox_matches_binary_table_prefix() {
        let sbox = build_sbox();
        assert_eq!(
            &sbox[0..16],
            b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76"
        );
        assert_eq!(sbox[0x53], 0xed);
    }

    #[test]
    fn aes_block_fips197_kats() {
        // FIPS-197 Appendix C: AES-128 and AES-256.
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let k128: Vec<u8> = (0..16u8).collect();
        let exp = aes_expand_key(&k128, 128).unwrap();
        assert_eq!(
            hex(&aes_encrypt_block(&pt, &exp, 128)),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        let k256: Vec<u8> = (0..32u8).collect();
        let exp = aes_expand_key(&k256, 256).unwrap();
        assert_eq!(exp.len(), 240);
        assert_eq!(
            hex(&aes_encrypt_block(&pt, &exp, 256)),
            "8ea2b7ca516745bfeafc49904b496089"
        );
        // Unsupported key size: the original returns without writing.
        assert_eq!(aes_expand_key(&k128, 512), None);
    }

    #[test]
    fn aes_cbc_sp800_38a_first_block() {
        // NIST SP 800-38A F.2.5 (CBC-AES256), first block.
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let exp = aes_expand_key(&key, 256).unwrap();
        let ct = aes_cbc_encrypt(&pt, &exp, 256, &iv).unwrap();
        assert_eq!(hex(&ct), "f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        // Length not a multiple of 16: the driver fails (returns 0).
        assert_eq!(aes_cbc_encrypt(&pt[..15], &exp, 256, &iv), None);
    }

    #[test]
    fn wyhash_matches_emulator_trace() {
        // Values produced by the model emulator (notes/vm_emu.py)
        // against the real binary image: seed mix and the hash of
        // the traced input string / of the empty input.
        assert_eq!(seed_mix_0(), 0xaea9_0da4_3358_e0f0);
        assert_eq!(
            wyhash_35dc0(b"feature-hash-seed", seed_mix_0()),
            0x3cfa_e408_f873_6d6f
        );
        assert_eq!(wyhash_35dc0(b"", seed_mix_0()), 0xd0cd_ba87_7ac4_46a9);
    }

    #[test]
    fn pkcs7_pad_81_to_96() {
        let padded = pkcs7_pad_2b0d4(&[0u8; 81]);
        assert_eq!(padded.len(), 96);
        assert!(padded[81..].iter().all(|&b| b == 0x0f));
    }

    /// Validation vectors for the full pipeline. Oracle provenance:
    /// generated by the Python transcription in
    /// `notes/opcode224.md` (`oracle224.py`), which is validated
    /// against FIPS-197 / SP 800-38A known answers and against the
    /// model emulator's seed/h1 values above. The byte[] hash uses
    /// the payload's full length (the `GetArrayLength` result);
    /// see the notes for the emulator's length-0 reading and why it
    /// is treated as a descriptor artefact.
    #[test]
    fn feature_hash_224_vectors() {
        let slots = INTEGRITY_EXPECTED_154;
        // VEC0
        let mut kiv = [0u8; 48];
        for (i, b) in kiv.iter_mut().enumerate() {
            *b = i as u8;
        }
        let dev = DeviceInputs {
            key_iv: kiv,
            ..DeviceInputs::default()
        };
        assert_eq!(
            feature_hash_224("feature-hash-seed", &[1, 2, 3, 4], &slots, &dev),
            "AwA3XSGQcdezZucIDA1oOgMi0cx3sGdkFhdFpgdnCdUOOGvtCi7ZsbVoZJSfyUWtxw+Jgokf9F6CoLuQVL9EYEvwxeDygKa59BokMXUrbUkmuk7+e/7KEhTVz/8yBVij3Dc="
        );
        // VEC1: empty inputs, zero key/IV.
        let dev = DeviceInputs::default();
        assert_eq!(
            feature_hash_224("", &[], &slots, &dev),
            "AwDJc2DAv5HtgEL6SsZ6+9OvBilPNqNPVvS/4JtwQja0/PmzeuixOh5MNO+gwr3MDpSGWpzhuRg5cZV8xecr7mihxj+QxI8rippS09358Oezd9/8h0DUGhMGypHfnQoJi7Q="
        );
        // VEC2: bitmask 0x3f (slots 0..6 disturbed), 0xa5 key/IV.
        let mut slots2 = INTEGRITY_EXPECTED_154;
        for i in 0..6 {
            slots2[i] += 1;
        }
        let dev = DeviceInputs {
            key_iv: [0xa5u8; 48],
            ..DeviceInputs::default()
        };
        let payload: Vec<u8> = (0..32u8).collect();
        assert_eq!(
            feature_hash_224("hello", &payload, &slots2, &dev),
            "AwCfNLMyaZ6TH+cjxjlA6z+2oUgw8aU381Od0xDGg4FuWli+vXApFoFnZFRgnlCaw9686sxoktUtqY6cBvzxqJowZYEh8eNy5gaj3qOpnAsECc3i9YbHAAcjvgtevCT/4Q4="
        );
        // VEC3: wyhash main-loop paths (>48-byte payload), bitmask
        // 0xffff (all slots disturbed), descending key/IV.
        let mut slots3 = INTEGRITY_EXPECTED_154;
        for s in slots3.iter_mut() {
            *s += 1;
        }
        let mut kiv3 = [0u8; 48];
        for (i, b) in kiv3.iter_mut().enumerate() {
            *b = (47 - i) as u8;
        }
        let dev = DeviceInputs {
            key_iv: kiv3,
            ..DeviceInputs::default()
        };
        let payload: Vec<u8> = (0..100u8).collect();
        assert_eq!(
            feature_hash_224(
                "a longer input string for the wyhash main loop path!!",
                &payload,
                &slots3,
                &dev
            ),
            "AwCF8n7WHBBlIK6nY41rlfWIYdI8gGQmjleAY2QBnCoQ+XgwRokxXptQr/ibg/bcTRJ5zb2kBtX7fViNj3VzcrSZDZcI2NK/CAL8Pkt7Wi0rCzkf6DGqqKLiHI+dX70w8q4="
        );
    }
}

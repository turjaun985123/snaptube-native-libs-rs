//! Standard AES-128 with a reduced round count, as recovered from the
//! native AES layer of `libpglarmor.so`:
//!
//! * Key expansion at ELF `0xEEBC`: with flag `== 1` it produces the
//!   `Nk = 4` / `Nr = 6` schedule (a **reduced-round AES-128**); the
//!   Rcon table at `.rodata` `0x2C70` is indexed as `table[i >> 2]` for
//!   word `i >= 4`, so the first round constant actually read is the
//!   standard `0x01` at `0x2C71` (the `0x8D` byte at `0x2C70` is never
//!   used). Everything else is textbook AES — the S-box below is the
//!   standard table, stored verbatim in the binary at `.rodata`
//!   `0x2B70`.
//! * Context init at `0xEE88`: `keyexp(ctx, key, 1)`, then a 16-byte
//!   counter is copied to `ctx + 0xB0`.
//! * CTR transform at `0xF680`: textbook AES-CTR — encrypt the counter
//!   block, XOR the keystream into the buffer in place, increment the
//!   counter as a 128-bit big-endian integer. Block encryption at
//!   `0xF0F4` is the byte-oriented standard round function (final round
//!   without MixColumns), just with `Nr = 6`.
//!
//! Only encryption is needed: CTR mode uses the block cipher in the
//! encrypt direction for both sealing and opening.

/// Number of rounds the native context init always selects (flag `== 1`).
pub const AES_NR: usize = 6;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Round constants, `RCON[r]` for `r = 1..=10` (index 0 unused).
const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// AES-128 key schedule for `nr` rounds: `4 * (nr + 1)` words.
fn expand_key(key: &[u8; 16], nr: usize) -> Vec<[u8; 4]> {
    let mut w: Vec<[u8; 4]> = (0..4).map(|i| [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]).collect();
    for i in 4..4 * (nr + 1) {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            t = [
                SBOX[t[1] as usize] ^ RCON[i / 4],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
                SBOX[t[0] as usize],
            ];
        }
        w.push([
            w[i - 4][0] ^ t[0],
            w[i - 4][1] ^ t[1],
            w[i - 4][2] ^ t[2],
            w[i - 4][3] ^ t[3],
        ]);
    }
    w
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0x00 }
}

fn mul(x: u8, mut b: u8) -> u8 {
    let mut a = x;
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// An expanded AES-128 key with a chosen round count (the native layer
/// always uses [`AES_NR`]).
pub struct Aes128 {
    rk: Vec<[u8; 4]>,
    nr: usize,
}

impl Aes128 {
    /// Expand `key` for `nr` rounds (standard AES key schedule).
    pub fn new(key: &[u8; 16], nr: usize) -> Self {
        Aes128 { rk: expand_key(key, nr), nr }
    }

    /// Encrypt one 16-byte block (standard round function; the final
    /// round omits MixColumns).
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        // State is column-major: s[r][c] = block[4c + r].
        let mut s = [[0u8; 4]; 4];
        for c in 0..4 {
            for r in 0..4 {
                s[r][c] = block[4 * c + r];
            }
        }
        let add_round_key = |s: &mut [[u8; 4]; 4], rnd: usize, rk: &[[u8; 4]]| {
            for c in 0..4 {
                for r in 0..4 {
                    s[r][c] ^= rk[4 * rnd + c][r];
                }
            }
        };
        add_round_key(&mut s, 0, &self.rk);
        for rnd in 1..self.nr {
            sub_bytes(&mut s);
            shift_rows(&mut s);
            mix_columns(&mut s);
            add_round_key(&mut s, rnd, &self.rk);
        }
        sub_bytes(&mut s);
        shift_rows(&mut s);
        add_round_key(&mut s, self.nr, &self.rk);
        let mut out = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                out[4 * c + r] = s[r][c];
            }
        }
        out
    }

    /// AES-CTR: XOR `data` with the keystream of successive counter
    /// blocks, starting at `counter` and incrementing it as a 128-bit
    /// big-endian integer after each block (native `0xF680` semantics;
    /// `counter` is updated in place, mirroring `ctx + 0xB0`).
    pub fn ctr_xor(&self, counter: &mut [u8; 16], data: &mut [u8]) {
        for chunk in data.chunks_mut(16) {
            let ks = self.encrypt_block(counter);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
            // 128-bit big-endian increment.
            for i in (0..16).rev() {
                counter[i] = counter[i].wrapping_add(1);
                if counter[i] != 0 {
                    break;
                }
            }
        }
    }
}

fn sub_bytes(s: &mut [[u8; 4]; 4]) {
    for r in 0..4 {
        for c in 0..4 {
            s[r][c] = SBOX[s[r][c] as usize];
        }
    }
}

fn shift_rows(s: &mut [[u8; 4]; 4]) {
    for r in 1..4 {
        let row = [s[r][(0 + r) % 4], s[r][(1 + r) % 4], s[r][(2 + r) % 4], s[r][(3 + r) % 4]];
        s[r] = row;
    }
}

fn mix_columns(s: &mut [[u8; 4]; 4]) {
    for c in 0..4 {
        let col = [s[0][c], s[1][c], s[2][c], s[3][c]];
        s[0][c] = mul(col[0], 2) ^ mul(col[1], 3) ^ col[2] ^ col[3];
        s[1][c] = col[0] ^ mul(col[1], 2) ^ mul(col[2], 3) ^ col[3];
        s[2][c] = col[0] ^ col[1] ^ mul(col[2], 2) ^ mul(col[3], 3);
        s[3][c] = mul(col[0], 3) ^ col[1] ^ col[2] ^ mul(col[3], 2);
    }
}

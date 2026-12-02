//! AES-128 (FIPS-197) and AES-CFB-128, implemented from the specs in
//! pure Rust — the encryption layer of the MMKV format as recovered
//! from `libmmkv.so` v1.3.14 in the SnapTube APK.
//!
//! ## Binary evidence for the mode (REA/Ghidra + disassembly)
//!
//! The crypter object in the binary (the `AESCrypt` of MMKV):
//!
//! * Constructor at ELF `0x5fa14`: zeroes the object, copies the key
//!   into `this+0x18` with length `min(key_len, 16)`, copies the
//!   vector into `this+0x28` with length `min(vec_len, 16)` (when no
//!   vector is supplied the 16 bytes at `+0x18` are copied to `+0x28`),
//!   allocates a 244-byte key schedule at `this+0x8`, and tail-calls
//!   the AES *encrypt*-key setup with `bits = 0x80` (128) and the key
//!   pointer `this+0x18`. So: **AES-128 only**, key material is the
//!   raw `cryptKey` bytes **truncated to 16 bytes and zero-padded**
//!   (the object is zeroed before the copy), never hashed.
//! * `getVector`/`setVector` at ELF `0x5fb74` / `0x5fb04`: the vector
//!   lives at `this+0x28` (16 bytes); `setVector` also resets the
//!   u32 byte counter at `this+0x4` to 0. `loadFromFile` hands the
//!   crypter the 16 bytes at meta offset 12 (see `meta.rs`) — the IV
//!   is stored in the `.crc` file, exactly as this port does.
//! * Encrypt wrapper at ELF `0x5fb84` tail-calls ELF `0x60dd8` with
//!   `(in, len, out, key_schedule, this+0x28 /* ivec */,
//!   this+0x4 /* &num */)`. The core at `0x60dd8` is OpenSSL's
//!   `CRYPTO_cfb128_encrypt` encrypt direction: when `num == 0` it
//!   AES-encrypts the ivec **in place**, then per byte
//!   `out = in ^ ivec[num]`, stores `out` back into `ivec[num]`
//!   (ciphertext feedback) and emits it, `num = (num + 1) & 0xf`.
//! * Decrypt wrapper at ELF `0x5fbb4` tail-calls the twin core at
//!   ELF `0x60f7c`, identical except it stores the *input*
//!   (ciphertext) byte into `ivec[num]` — CFB decrypt, still using
//!   the block *encrypt* function (only an encrypt key schedule is
//!   ever built).
//!
//! That is **AES-CFB with a 128-bit segment size (CFB-128)** over a
//! single continuous stream: the data region of an encrypted store
//! is one CFB stream keyed by `cryptKey` and started from the meta
//! IV; the `(ivec, num)` state simply carries across appends, and a
//! fresh open resets it to the stored IV (`setVector` from
//! `loadFromFile`). This module mirrors those semantics exactly,
//! including mid-block resume via `num`.
//!
//! Only the AES *encryption* direction is implemented, because CFB
//! needs nothing else — the same reason the binary only builds an
//! encrypt key schedule for the crypter.

/// AES substitution box (FIPS-197, Figure 7).
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// Round constants for AES-128 key expansion (FIPS-197, §5.2).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Multiply by x (0x02) in GF(2^8) modulo the AES polynomial.
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0x00 }
}

/// An AES-128 block cipher, encryption direction only.
#[derive(Debug, Clone)]
pub struct Aes128 {
    /// 11 round keys concatenated (176 bytes), FIPS-197 §5.2.
    round_keys: [u8; 176],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Aes128 {
        let mut rk = [0u8; 176];
        rk[..16].copy_from_slice(key);
        let mut round = 0usize;
        let mut i = 16usize;
        while i < 176 {
            let mut temp = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
            if i % 16 == 0 {
                // RotWord, SubWord, Rcon.
                temp = [
                    SBOX[temp[1] as usize] ^ RCON[round],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
                round += 1;
            }
            for &t in &temp {
                rk[i] = rk[i - 16] ^ t;
                i += 1;
            }
        }
        Aes128 { round_keys: rk }
    }

    /// Encrypt one 16-byte block in place (FIPS-197, §5.1). The state
    /// is column-major: `block[r + 4*c]` is row `r`, column `c`,
    /// exactly the byte order of the input/output block.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0..16]);
        for round in 1..10 {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.round_keys[round * 16..round * 16 + 16]);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[160..176]);
    }
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8]) {
    for i in 0..16 {
        state[i] ^= rk[i];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    // Row 1: shift left by 1; row 2: by 2; row 3: by 3 (row 0 unchanged).
    state[1] = s[5];
    state[5] = s[9];
    state[9] = s[13];
    state[13] = s[1];
    state[2] = s[10];
    state[6] = s[14];
    state[10] = s[2];
    state[14] = s[6];
    state[3] = s[15];
    state[7] = s[3];
    state[11] = s[7];
    state[15] = s[11];
}

fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        state[i + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        state[i + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        state[i + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

/// Derive the 16-byte AES key from a `cryptKey` string the way the
/// binary's crypter constructor does: raw bytes, truncated to 16,
/// zero-padded to 16. No hashing or stretching of any kind.
pub fn crypt_key_bytes(crypt_key: &str) -> [u8; 16] {
    let src = crypt_key.as_bytes();
    let mut key = [0u8; 16];
    let n = core::cmp::min(src.len(), 16);
    key[..n].copy_from_slice(&src[..n]);
    key
}

/// AES-CFB-128 stream state: the block cipher, the 16-byte feedback
/// register (`ivec` at crypter+0x28 in the binary) and the byte
/// offset within the current segment (`num` at crypter+0x4).
/// Mirrors OpenSSL `CRYPTO_cfb128_encrypt` semantics, so a stream
/// may be fed in arbitrarily sized chunks with identical results.
#[derive(Debug, Clone)]
pub struct Cfb128 {
    aes: Aes128,
    ivec: [u8; 16],
    num: usize,
}

impl Cfb128 {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Cfb128 {
        Cfb128 {
            aes: Aes128::new(key),
            ivec: *iv,
            num: 0,
        }
    }

    /// Reset the stream to a fresh vector (the binary's `setVector`:
    /// copies the vector in and zeroes `num`).
    pub fn reset(&mut self, iv: &[u8; 16]) {
        self.ivec = *iv;
        self.num = 0;
    }

    pub fn encrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.num == 0 {
                // ivec = AES_encrypt(ivec): the keystream block.
                let mut ks = self.ivec;
                self.aes.encrypt_block(&mut ks);
                self.ivec = ks;
            }
            let c = *byte ^ self.ivec[self.num];
            self.ivec[self.num] = c; // ciphertext feedback
            *byte = c;
            self.num = (self.num + 1) & 0x0f;
        }
    }

    pub fn decrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.num == 0 {
                let mut ks = self.ivec;
                self.aes.encrypt_block(&mut ks);
                self.ivec = ks;
            }
            let c = *byte;
            *byte = c ^ self.ivec[self.num];
            self.ivec[self.num] = c; // ciphertext feedback
            self.num = (self.num + 1) & 0x0f;
        }
    }
}

/// One-shot helpers (fresh stream from `iv`).
pub fn cfb128_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    Cfb128::new(key, iv).encrypt(data);
}

pub fn cfb128_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    Cfb128::new(key, iv).decrypt(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_fips197_known_answer() {
        // FIPS-197, Appendix B / C.1.
        let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let mut block: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(block.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
    }

    #[test]
    fn aes128_zero_key_zero_block() {
        // Well-known AES-128 all-zero vector.
        let mut block = [0u8; 16];
        Aes128::new(&[0u8; 16]).encrypt_block(&mut block);
        assert_eq!(block.to_vec(), hex("66e94bd4ef8a2c3b884cfa59ca342b2e"));
    }

    #[test]
    fn cfb128_nist_sp800_38a_vectors() {
        // NIST SP 800-38A, F.3.13 (CFB128-AES128), first two segments.
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex(concat!(
            "6bc1bee22e409f96e93d7e117393172a",
            "ae2d8a571e03ac9c9eb76fac45af8e51"
        ));
        let cipher = hex(concat!(
            "3b3fd92eb72dad20333449f8e83cfb4a",
            "c8a64537a0b3a93fcde3cdad9f1ce58b"
        ));
        let mut buf = plain.clone();
        cfb128_encrypt(&key, &iv, &mut buf);
        assert_eq!(buf, cipher);
        cfb128_decrypt(&key, &iv, &mut buf);
        assert_eq!(buf, plain);
    }

    #[test]
    fn cfb128_chunked_feeding_matches_one_shot() {
        // The (ivec, num) state must carry across calls exactly as in
        // the binary, where appends feed the crypter entry by entry.
        let key = crypt_key_bytes("chunked-key");
        let iv = [7u8; 16];
        let mut data: Vec<u8> = (0u8..100).collect();
        let mut one_shot = data.clone();
        cfb128_encrypt(&key, &iv, &mut one_shot);
        let mut stream = Cfb128::new(&key, &iv);
        for chunk in data.chunks_mut(7) {
            stream.encrypt(chunk);
        }
        assert_eq!(data, one_shot);
        // And decryption fed one byte at a time inverts it.
        let mut dec = Cfb128::new(&key, &iv);
        for chunk in data.chunks_mut(1) {
            dec.decrypt(chunk);
        }
        assert_eq!(data, (0u8..100).collect::<Vec<u8>>());
    }

    #[test]
    fn crypt_key_truncates_and_zero_pads() {
        assert_eq!(crypt_key_bytes(""), [0u8; 16]);
        let mut expect = [0u8; 16];
        expect[..3].copy_from_slice(b"abc");
        assert_eq!(crypt_key_bytes("abc"), expect);
        assert_eq!(
            crypt_key_bytes("0123456789abcdefXYZ"),
            *b"0123456789abcdef"
        );
    }
}

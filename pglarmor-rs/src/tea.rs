//! The TEA-variant CBC layer of `libpglarmor.so` — the transform behind
//! `bc(1010)` — recovered from the native core at ELF `0x3720`, the block
//! function at `0x4068`, and the VM program at `0x21A0` that assembles
//! its input block (see README §4c for the full evidence chain).
//!
//! Message shape produced by the encrypt side:
//!
//! ```text
//! [0x04] ‖ body ‖ trailer(32)
//! body    = post-XOR-masked TEA-CBC ciphertext of the assembled block
//! trailer = indices' ‖ (rnd16' ⊕ xkey‖xkey) ‖ (IV[0..4] ⊕ xkey[0..4])
//! ```
//!
//! The assembled block (the CBC plaintext) is:
//!
//! ```text
//! [zpad] ‖ 0×h ‖ payload ‖ tail
//! zpad = (8 − (len mod 8)) mod 8          — number of trailing zero pad bytes
//! h    = (zpad + 7) mod 4                 — header zero bytes after the first
//! tail = [0x0C, 0x00] ‖ random            — fills the block to a multiple of 8
//! block_len = round_up_8(len + 8);  payload_len = block_len − 8 − zpad
//! ```
//!
//! In the native binary the first block byte is `(heap_ptr & 0xF8) | zpad`
//! — its high five bits are heap-address noise, so any reader must mask
//! with `& 7`. This port writes the clean value `zpad`.

/// TEA delta of the block function at `0x4068`.
pub const TEA_DELTA: u32 = 0x9E37_79B9;

/// The 8-byte repeating XOR key at `.rodata` `0x2130` (via slot
/// `0x183D8`), used to mask the trailer's key/IV material.
pub const XOR_KEY: [u8; 8] = [0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0xf5, 0xad];

/// Fixed second half of the CBC IV (`.rodata` dword at `0x218C`).
pub const IV_TAIL: [u8; 4] = [0xa3, 0xe1, 0xea, 0xf4];

/// Marker written at the start of the assembled block's random tail.
pub const TAIL_MARKER: [u8; 2] = [0x0c, 0x00];

fn mix(v: u32) -> u32 {
    ((v << 4) ^ (v >> 5)).wrapping_add(v)
}

/// The nonstandard TEA-variant block encryption at `0x4068`
/// (big-endian I/O, `sum` stepping by [`TEA_DELTA`]; **not** textbook
/// TEA — note the `+ v` term inside the XOR).
pub fn tea_encrypt_block(k: &[u32; 4], v0: u32, v1: u32, rounds: u32) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut sum = 0u32;
    for _ in 0..rounds {
        sum = sum.wrapping_add(TEA_DELTA);
        v0 = v0.wrapping_add(mix(v1) ^ sum.wrapping_add(k[(sum & 3) as usize]));
        v1 = v1.wrapping_add(mix(v0) ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]));
    }
    (v0, v1)
}

/// Inverse of [`tea_encrypt_block`].
pub fn tea_decrypt_block(k: &[u32; 4], v0: u32, v1: u32, rounds: u32) -> (u32, u32) {
    let (mut v0, mut v1) = (v0, v1);
    let mut sum = TEA_DELTA.wrapping_mul(rounds);
    for _ in 0..rounds {
        v1 = v1.wrapping_sub(mix(v0) ^ sum.wrapping_add(k[((sum >> 11) & 3) as usize]));
        v0 = v0.wrapping_sub(mix(v1) ^ sum.wrapping_add(k[(sum & 3) as usize]));
        sum = sum.wrapping_sub(TEA_DELTA);
    }
    (v0, v1)
}

fn rounds_for(iv0: &[u8; 4]) -> u32 {
    16 + 4 * (u32::from_le_bytes(*iv0) % 5)
}

fn key_words(rnd16: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([rnd16[0], rnd16[1], rnd16[2], rnd16[3]]),
        u32::from_be_bytes([rnd16[4], rnd16[5], rnd16[6], rnd16[7]]),
        u32::from_be_bytes([rnd16[8], rnd16[9], rnd16[10], rnd16[11]]),
        u32::from_be_bytes([rnd16[12], rnd16[13], rnd16[14], rnd16[15]]),
    ]
}

/// The native encrypt core at `0x3720`, made deterministic: the caller
/// supplies everything the original reads from `/dev/urandom` and from
/// its `time(0)`-seeded `rand()` — `iv_rand4` (first half of the IV;
/// the second half is the constant [`IV_TAIL`]), `rnd16` (the TEA key
/// bytes) and `indices` (the 12 sample indices, each
/// `< min(block_len, 0xFF)`).
///
/// Returns `body ‖ trailer` (`block.len() + 32` bytes), or `None` if
/// the block length is not a multiple of 8 (the native core returns
/// `−1` in that case) or an index is out of range.
pub fn core_encrypt(
    block: &[u8],
    iv_rand4: &[u8; 4],
    rnd16: &[u8; 16],
    indices: &[u8; 12],
) -> Option<Vec<u8>> {
    if block.is_empty() || block.len() % 8 != 0 {
        return None;
    }
    let limit = block.len().min(0xFF);
    if indices.iter().any(|&i| (i as usize) >= limit) {
        return None;
    }
    let mut iv = [0u8; 8];
    iv[..4].copy_from_slice(iv_rand4);
    iv[4..].copy_from_slice(&IV_TAIL);
    let k = key_words(rnd16);
    let rounds = rounds_for(iv_rand4);

    // CBC layer.
    let mut body = block.to_vec();
    let mut chain = iv;
    for chunk in body.chunks_exact_mut(8) {
        for j in 0..8 {
            chunk[j] ^= chain[j];
        }
        let v0 = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let v1 = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let (e0, e1) = tea_encrypt_block(&k, v0, v1, rounds);
        chunk[..4].copy_from_slice(&e0.to_be_bytes());
        chunk[4..].copy_from_slice(&e1.to_be_bytes());
        chain.copy_from_slice(chunk);
    }

    // Sample table (draw order) + post-XOR mask. The native sorted
    // buffer is deduplicated in place by the module-2 stub at 0xEAF8,
    // whose return value is the distinct count; the mask loop skips
    // exactly the distinct sorted indices.
    let samples: [u8; 12] = core::array::from_fn(|i| body[indices[i] as usize]);
    let mut distinct: Vec<u8> = indices.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    let mut next = 0usize;
    for (pos, byte) in body.iter_mut().enumerate() {
        if next < distinct.len() && pos == distinct[next] as usize {
            next += 1;
        } else {
            *byte ^= samples[pos % 12];
        }
    }

    // Trailer: swap rnd16[3] <-> indices[5] (both swapped values are
    // used), mask the key bytes with xkey‖xkey, the IV head with
    // xkey[0..4].
    let mut trailer = Vec::with_capacity(32);
    let mut idx_out = *indices;
    idx_out[5] = rnd16[3];
    trailer.extend_from_slice(&idx_out);
    let mut rnd_out = *rnd16;
    rnd_out[3] = indices[5];
    for i in 0..16 {
        trailer.push(rnd_out[i] ^ XOR_KEY[i & 7]);
    }
    for i in 0..4 {
        trailer.push(iv[i] ^ XOR_KEY[i]);
    }

    let mut out = body;
    out.extend_from_slice(&trailer);
    Some(out)
}

/// Inverse of [`core_encrypt`]: recover the assembled block from
/// `body ‖ trailer` as produced by the native core. This is the
/// server-side counterpart of the `bc(1010)` transform; the client's
/// own `bc(1011)` does something else entirely (see README §4c).
pub fn core_decrypt(body: &[u8], trailer: &[u8; 32]) -> Option<Vec<u8>> {
    if body.is_empty() || body.len() % 8 != 0 {
        return None;
    }
    // Un-swap and unmask the trailer.
    let mut indices = [0u8; 12];
    indices.copy_from_slice(&trailer[..12]);
    let mut rnd16 = [0u8; 16];
    for i in 0..16 {
        rnd16[i] = trailer[12 + i] ^ XOR_KEY[i & 7];
    }
    let key_byte3 = indices[5];
    indices[5] = rnd16[3];
    rnd16[3] = key_byte3;
    let mut iv = [0u8; 8];
    for i in 0..4 {
        iv[i] = trailer[28 + i] ^ XOR_KEY[i];
    }
    iv[4..].copy_from_slice(&IV_TAIL);
    let limit = body.len().min(0xFF);
    if indices.iter().any(|&i| (i as usize) >= limit) {
        return None;
    }

    // Undo the post-XOR mask (sampled positions were left unchanged,
    // so the samples read back are the original ones).
    let samples: [u8; 12] = core::array::from_fn(|i| body[indices[i] as usize]);
    let mut distinct: Vec<u8> = indices.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    let mut plain = body.to_vec();
    let mut next = 0usize;
    for (pos, byte) in plain.iter_mut().enumerate() {
        if next < distinct.len() && pos == distinct[next] as usize {
            next += 1;
        } else {
            *byte ^= samples[pos % 12];
        }
    }

    // CBC-decrypt.
    let k = key_words(&rnd16);
    let rounds = rounds_for(&[iv[0], iv[1], iv[2], iv[3]]);
    let mut chain = iv;
    for chunk in plain.chunks_exact_mut(8) {
        let mut saved = [0u8; 8];
        saved.copy_from_slice(chunk);
        let v0 = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let v1 = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let (d0, d1) = tea_decrypt_block(&k, v0, v1, rounds);
        chunk[..4].copy_from_slice(&d0.to_be_bytes());
        chunk[4..].copy_from_slice(&d1.to_be_bytes());
        for j in 0..8 {
            chunk[j] ^= chain[j];
        }
        chain = saved;
    }
    Some(plain)
}

/// Assemble the CBC input block for a payload, per the encrypt VM
/// program at `0x21A0`. `tail_rand` supplies the random tail bytes
/// (at least `tail_size − 2` are consumed; the native program fills
/// the whole tail from `/dev/urandom` before the marker overwrites
/// its first two bytes).
pub fn assemble_block(payload: &[u8], tail_rand: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let zpad = (8 - (len % 8)) % 8;
    let h = (zpad + 7) & 3;
    let block_len = (len + 15) & !7usize;
    let tail_size = block_len - 1 - h - len;
    let mut block = vec![0u8; block_len];
    block[0] = zpad as u8;
    block[1 + h..1 + h + len].copy_from_slice(payload);
    let tail = 1 + h + len;
    block[tail] = TAIL_MARKER[0];
    block[tail + 1] = TAIL_MARKER[1];
    let fill = (tail_size - 2).min(tail_rand.len());
    block[tail + 2..tail + 2 + fill].copy_from_slice(&tail_rand[..fill]);
    block
}

/// Take apart an assembled block: returns the payload, checking the
/// tail marker as an integrity signal. The first byte is masked with
/// `& 7` (the native writer ORs heap-pointer noise into its high
/// bits).
pub fn disassemble_block(block: &[u8]) -> Option<&[u8]> {
    if block.len() < 16 || block.len() % 8 != 0 {
        return None;
    }
    let zpad = (block[0] & 7) as usize;
    let h = (zpad + 7) & 3;
    let payload_len = block.len().checked_sub(8 + zpad)?;
    let tail = 1 + h + payload_len;
    if block[tail] != TAIL_MARKER[0] || block[tail + 1] != TAIL_MARKER[1] {
        return None;
    }
    Some(&block[1 + h..1 + h + payload_len])
}

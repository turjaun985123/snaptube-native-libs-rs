//! Table-driven CRC-32 (the zlib / IEEE 802.3 variant: reflected,
//! polynomial `0xEDB88320`, init `0xFFFF_FFFF`, final XOR `0xFFFF_FFFF`).
//!
//! Evidence from the analysed binary: `libmmkv.so` imports the symbol
//! `crc32` (from `libz.so`, in its NEEDED list) and its log strings speak
//! of `m_crcDigest`, `checkFileCRCValid` and
//! `check crc [%s] fail, crc32:%u, m_crcDigest:%u`. That is exactly this
//! CRC. Implemented here from scratch so the crate needs no dependencies.

const POLY: u32 = 0xEDB8_8320;

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { POLY ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = build_table();

/// Running CRC-32 state, so a digest can be fed in chunks.
#[derive(Debug, Clone)]
pub struct Crc32 {
    state: u32,
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32 {
    pub fn new() -> Self {
        Crc32 { state: 0xFFFF_FFFF }
    }

    pub fn update(&mut self, data: &[u8]) {
        let mut c = self.state;
        for &b in data {
            c = TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
        }
        self.state = c;
    }

    pub fn finalize(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

/// One-shot CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut h = Crc32::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        // The canonical CRC-32 check value.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32(b"abc"), 0x3524_41C2);
    }

    #[test]
    fn chunked_equals_one_shot() {
        let data: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
        let mut h = Crc32::new();
        h.update(&data[..17]);
        h.update(&data[17..]);
        assert_eq!(h.finalize(), crc32(&data));
    }
}

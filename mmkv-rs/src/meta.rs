//! The `.crc` meta file.
//!
//! The data file's companion is `<id>.crc`. The binary's log strings name
//! the fields this file carries — `m_crcDigest`, a meta-info `version`,
//! a `sequence`, an actual size, `flags` printed as `0x%llx`, a 16-byte
//! AES initialisation vector (the "vector" of `getVector` / AESCrypt),
//! and a last-confirmed pair (`lastActualSize`, `lastActualCRC`, from
//! `check [%s] error: lastActualSize %u, lastActualCRC %u`).
//!
//! The offsets through `actual_size` are now binary-derived (REA audit
//! of `libmmkv.so`): `loadFromFile` (FUN_0014c3dc) hands 16 bytes at
//! meta+0xc to the crypter's set-vector — the IV sits at offset 12 —
//! and `readActualSize` (FUN_0014cb34) reads the meta actual size as a
//! u32 at index 7 = offset 28. The native meta struct is at least 112
//! bytes (the reset path in `loadFromFile` copies 14 qwords); the
//! offsets of `flags` and the last-confirmed pair were *not* pinned
//! down by the audit, so their placement below (and the 128-byte total
//! with a zeroed tail) remains this port's choice (see README,
//! "Evidence and limits").
//!
//! Layout (all integers little-endian):
//!
//! ```text
//! offset  size  field
//!      0     4  crc_digest    CRC-32 of data bytes [4, 4 + actual_size)
//!      4     4  version       meta-info version (this port writes 4)
//!      8     4  sequence      bumped on every full write-back
//!     12    16  iv            AES IV / "vector"; all-zero = no encryption
//!     28     4  actual_size   valid bytes after the 4-byte data header
//!     32     8  (reserved, zero)
//!     40     8  flags
//!     48     4  last_actual_size
//!     52     4  last_crc_digest
//!     56    72  (reserved, zero)
//! ```
//! Total: 128 bytes.

use crate::Error;

/// Meta-info version written by this port. In the public MMKV version
/// enum, 4 is the revision that added the `flags` field.
pub const META_VERSION: u32 = 4;

/// Total size of the meta file as written by this port.
pub const META_FILE_SIZE: usize = 128;

/// Flag bit (public MMKV design): per-key expiration dates are recorded
/// inside this store. This port does not write it; it is defined so the
/// field is documented rather than magic.
pub const FLAG_ENABLE_KEY_EXPIRE: u64 = 1 << 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaInfo {
    pub crc_digest: u32,
    pub version: u32,
    pub sequence: u32,
    /// Valid bytes after the 4-byte data header. A u32 in the native
    /// meta struct (offset 28, read as `puVar6[7]` by
    /// `readActualSize`); this field was a u64 at the wrong offset in
    /// an earlier revision of this port (see README changelog).
    pub actual_size: u32,
    pub iv: [u8; 16],
    pub flags: u64,
    pub last_actual_size: u32,
    pub last_crc_digest: u32,
}

impl Default for MetaInfo {
    fn default() -> Self {
        MetaInfo {
            crc_digest: 0,
            version: META_VERSION,
            sequence: 0,
            actual_size: 0,
            iv: [0u8; 16],
            flags: 0,
            last_actual_size: 0,
            last_crc_digest: 0,
        }
    }
}

impl MetaInfo {
    /// True when an AES initialisation vector is recorded, i.e. the
    /// store was created/re-keyed with a crypt key. MMKV generates a
    /// fresh random IV whenever a key is set, and a plaintext store
    /// carries an all-zero vector.
    pub fn has_iv(&self) -> bool {
        self.iv.iter().any(|&b| b != 0)
    }

    pub fn encode(&self) -> [u8; META_FILE_SIZE] {
        let mut out = [0u8; META_FILE_SIZE];
        out[0..4].copy_from_slice(&self.crc_digest.to_le_bytes());
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        out[12..28].copy_from_slice(&self.iv);
        out[28..32].copy_from_slice(&self.actual_size.to_le_bytes());
        out[40..48].copy_from_slice(&self.flags.to_le_bytes());
        out[48..52].copy_from_slice(&self.last_actual_size.to_le_bytes());
        out[52..56].copy_from_slice(&self.last_crc_digest.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<MetaInfo, Error> {
        if buf.len() < 56 {
            return Err(Error::Malformed("meta file shorter than 56 bytes"));
        }
        let u32_at = |off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let u64_at = |off: usize| u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&buf[12..28]);
        Ok(MetaInfo {
            crc_digest: u32_at(0),
            version: u32_at(4),
            sequence: u32_at(8),
            actual_size: u32_at(28),
            iv,
            flags: u64_at(40),
            last_actual_size: u32_at(48),
            last_crc_digest: u32_at(52),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_round_trip_and_offsets() {
        let m = MetaInfo {
            crc_digest: 0xCBF4_3926,
            version: META_VERSION,
            sequence: 7,
            actual_size: 0x0102_0304,
            iv: [9u8; 16],
            flags: FLAG_ENABLE_KEY_EXPIRE,
            last_actual_size: 42,
            last_crc_digest: 43,
        };
        let bytes = m.encode();
        assert_eq!(bytes.len(), META_FILE_SIZE);
        // Spot-check the documented (binary-derived) offsets: the IV
        // occupies 12..28 and the u32 actual_size sits at 28, right
        // after it — a size written at 16 would land inside the IV.
        assert_eq!(&bytes[0..4], &0xCBF4_3926u32.to_le_bytes());
        assert_eq!(&bytes[12..28], &[9u8; 16]);
        assert_eq!(&bytes[28..32], &0x0102_0304u32.to_le_bytes());
        assert_eq!(MetaInfo::decode(&bytes).unwrap(), m);
        assert!(m.has_iv());
        assert!(!MetaInfo::default().has_iv());
    }
}

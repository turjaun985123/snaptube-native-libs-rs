//! Report UUIDs.
//!
//! Crashpad names every report by a UUID. The text form is direct
//! evidence: `libcrashlytics-common.so` contains the format string
//! `"%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x"` (and a second
//! copy using `%04hx`/`%02hhx` field widths), plus the log line
//! `"Couldn't interpret report uuid"` for parse failures.

use std::fmt;

/// A 128-bit report identifier, formatted as
/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (lowercase hex).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uuid {
    bytes: [u8; 16],
}

impl Uuid {
    /// Wraps raw bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Uuid {
        Uuid { bytes }
    }

    /// Builds a UUID from a `u128` (big-endian byte order). Useful for
    /// deterministic ids in tests; the native code generates random
    /// UUIDs from `/dev/urandom` (string evidence in the common lib).
    pub fn from_u128(value: u128) -> Uuid {
        Uuid {
            bytes: value.to_be_bytes(),
        }
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Parses the canonical hyphenated text form. Uppercase hex is
    /// accepted; the emitted form is always lowercase, matching the
    /// native `%x` format string.
    pub fn parse(text: &str) -> Result<Uuid, UuidError> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return Err(UuidError::BadLength);
        }
        let mut out = [0u8; 16];
        let mut nibble_count = 0usize;
        let mut current: u8 = 0;
        for (i, &c) in bytes.iter().enumerate() {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                if c != b'-' {
                    return Err(UuidError::BadHyphen);
                }
                continue;
            }
            let digit = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(UuidError::BadDigit),
            };
            if nibble_count % 2 == 0 {
                current = digit << 4;
            } else {
                current |= digit;
                out[nibble_count / 2] = current;
            }
            nibble_count += 1;
        }
        if nibble_count != 32 {
            return Err(UuidError::BadLength);
        }
        Ok(Uuid { bytes: out })
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.bytes;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
            b[13], b[14], b[15]
        )
    }
}

/// Why a UUID string was rejected (the native equivalent is the log
/// line `"Couldn't interpret report uuid"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UuidError {
    /// Not exactly 36 characters.
    BadLength,
    /// A `-` was missing at position 8, 13, 18 or 23.
    BadHyphen,
    /// A non-hex character was found.
    BadDigit,
}

impl fmt::Display for UuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            UuidError::BadLength => "uuid has wrong length",
            UuidError::BadHyphen => "uuid is missing a hyphen",
            UuidError::BadDigit => "uuid contains a non-hex character",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for UuidError {}

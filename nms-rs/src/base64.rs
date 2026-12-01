//! Standard Base64 (RFC 4648, with padding) — pure logic.
//!
//! The original binary embeds the standard alphabet
//! `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
//! as a mergeable string in `.rodata`, i.e. the native code performs
//! Base64 with exactly this alphabet. The codec below is a clean,
//! dependency-free implementation of that same standard transform
//! (the original's internal call graph is obfuscated, so this is a
//! port of the *transform*, verified against the RFC test vectors).

/// The standard alphabet, byte-identical to the table in the binary.
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padding byte.
pub const PAD: u8 = b'=';

/// Errors returned by [`decode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input length is not a multiple of 4.
    InvalidLength,
    /// A byte outside the alphabet (and not padding) was found.
    InvalidByte(u8),
    /// Padding appears anywhere other than the final group.
    InvalidPadding,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidLength => write!(f, "base64 input length is not a multiple of 4"),
            Error::InvalidByte(b) => write!(f, "invalid base64 byte: {b:#04x}"),
            Error::InvalidPadding => write!(f, "base64 padding in an unexpected position"),
        }
    }
}

impl std::error::Error for Error {}

fn value_of(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode bytes to Base64 with padding.
pub fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        } else {
            out.push(PAD as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        } else {
            out.push(PAD as char);
        }
    }
    out
}

/// Decode Base64 with padding. Whitespace is *not* skipped (the
/// original's table-driven decoder has no whitespace entries either).
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err(Error::InvalidLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let groups = bytes.len() / 4;
    for (gi, group) in bytes.chunks(4).enumerate() {
        let last = gi + 1 == groups;
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in group.iter().enumerate() {
            if b == PAD {
                if !last || i < 2 {
                    return Err(Error::InvalidPadding);
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err(Error::InvalidPadding);
                }
                vals[i] = value_of(b).ok_or(Error::InvalidByte(b))?;
            }
        }
        if pad > 2 {
            return Err(Error::InvalidPadding);
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg==");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"foob"), "Zm9vYg==");
        assert_eq!(encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn round_trip() {
        for input in [&b""[..], b"x", b"hello world", &[0u8, 1, 2, 250, 251, 252, 253]] {
            assert_eq!(decode(&encode(input)).unwrap(), input.to_vec());
        }
        assert_eq!(decode("Zm9vYmFy").unwrap(), b"foobar".to_vec());
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(decode("Zg="), Err(Error::InvalidLength));
        assert_eq!(decode("Z*=="), Err(Error::InvalidByte(b'*')));
        assert_eq!(decode("Zg==Zg=="), Err(Error::InvalidPadding));
        assert_eq!(decode("===="), Err(Error::InvalidPadding));
    }

    #[test]
    fn alphabet_matches_binary_table() {
        assert_eq!(
            ALPHABET,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        );
    }
}

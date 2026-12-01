//! Standard-alphabet Base64, matching the two `android.util.Base64`
//! modes the Java wrapper `PglCryptUtils` uses:
//!
//! * **decode** with flags `0` (`DEFAULT`) in `cypher4Decrypt` —
//!   standard alphabet with `=` padding; Android's decoder tolerates
//!   whitespace in the input, and so does this one.
//! * **encode** with flag `2` (`NO_WRAP`) in
//!   `cypher4EncryptWithNoWrapBase64` — standard alphabet with `=`
//!   padding and no line wrapping, which is exactly what
//!   [`base64_encode_no_wrap`] produces.
//!
//! This module exists because the crate is zero-dependency; it is a
//! supporting utility for the recovered pipeline, not part of the
//! native library (the original `.so` contains no Base64 code — all
//! Base64 work happens on the Java side).

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Errors of [`base64_decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64Error {
    /// A byte that is neither in the standard alphabet, nor `=`
    /// padding, nor ASCII whitespace was encountered.
    InvalidByte(u8),
    /// The (whitespace-stripped) input length is not a multiple of 4,
    /// or padding appears somewhere other than the final group.
    InvalidLength,
}

impl std::fmt::Display for Base64Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Base64Error::InvalidByte(b) => write!(f, "invalid base64 byte {b:#04x}"),
            Base64Error::InvalidLength => write!(f, "invalid base64 length or padding"),
        }
    }
}

impl std::error::Error for Base64Error {}

fn value_of(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode with the standard alphabet, `=` padding, and no line
/// wrapping (Android `Base64.NO_WRAP`, flag value 2).
pub fn base64_encode_no_wrap(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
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
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode standard-alphabet Base64 with `=` padding, ignoring ASCII
/// whitespace (Android `Base64.DEFAULT` decode behaviour, flags `0`).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 != 0 {
        return Err(Base64Error::InvalidLength);
    }
    let groups = cleaned.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (gi, group) in cleaned.chunks(4).enumerate() {
        let is_last = gi + 1 == groups;
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &byte) in group.iter().enumerate() {
            if byte == b'=' {
                if !is_last {
                    return Err(Base64Error::InvalidLength);
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err(Base64Error::InvalidLength);
                }
                match value_of(byte) {
                    Some(v) => vals[i] = v,
                    None => return Err(Base64Error::InvalidByte(byte)),
                }
            }
        }
        if pad > 2 {
            return Err(Base64Error::InvalidLength);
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

//! Protobuf-style variable-length integer coding — the "MiniPB" coding
//! MMKV uses on disk (the binary contains `MiniPBCoder.cpp` and the
//! string `InvalidProtocolBuffer malformed varint32`).
//!
//! * Unsigned values are LEB128: 7 payload bits per byte, little-endian
//!   group order, high bit = continuation.
//! * A varint32 is at most 5 bytes, a varint64 at most 10 bytes.

use crate::Error;

/// Number of bytes the varint encoding of `v` occupies.
pub fn varint32_size(v: u32) -> usize {
    let bits = 32 - v.leading_zeros();
    core::cmp::max(1, ((bits + 6) / 7) as usize)
}

/// Number of bytes the varint encoding of `v` occupies.
pub fn varint64_size(v: u64) -> usize {
    let bits = 64 - v.leading_zeros();
    core::cmp::max(1, ((bits + 6) / 7) as usize)
}

pub fn write_varint32(out: &mut Vec<u8>, v: u32) {
    let mut v = v;
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
}

pub fn write_varint64(out: &mut Vec<u8>, v: u64) {
    let mut v = v;
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
}

/// A cursor over a byte slice that reads MiniPB primitives.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn read_varint32(&mut self) -> Result<u32, Error> {
        let mut result: u32 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err(Error::Malformed("varint32 runs past end of buffer"));
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            if shift == 28 {
                // 5th byte: only the low 4 bits may be used and it must
                // terminate the value.
                if b > 0x0F {
                    return Err(Error::Malformed("malformed varint32"));
                }
                result |= u32::from(b) << shift;
                return Ok(result);
            }
            result |= u32::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    pub fn read_varint64(&mut self) -> Result<u64, Error> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                return Err(Error::Malformed("varint64 runs past end of buffer"));
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            if shift == 63 {
                if b > 1 {
                    return Err(Error::Malformed("malformed varint64"));
                }
                result |= u64::from(b) << shift;
                return Ok(result);
            }
            result |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.remaining() < len {
            return Err(Error::Malformed("length-prefixed field runs past end"));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    /// Read a length-delimited field: varint32 length + that many bytes.
    pub fn read_length_delimited(&mut self) -> Result<&'a [u8], Error> {
        let len = self.read_varint32()? as usize;
        self.read_bytes(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_encodings_are_canonical() {
        let cases: &[(u32, &[u8])] = &[
            (0, &[0x00]),
            (1, &[0x01]),
            (127, &[0x7F]),
            (128, &[0x80, 0x01]),
            (300, &[0xAC, 0x02]),
            (u32::MAX, &[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
        ];
        for (v, enc) in cases {
            let mut out = Vec::new();
            write_varint32(&mut out, *v);
            assert_eq!(&out, enc, "encode {v}");
            assert_eq!(varint32_size(*v), enc.len());
            let mut r = Reader::new(&out);
            assert_eq!(r.read_varint32().unwrap(), *v);
            assert!(r.is_empty());
        }
    }

    #[test]
    fn varint64_round_trip() {
        for v in [0u64, 1, 300, u64::from(u32::MAX), i64::MIN as u64, u64::MAX] {
            let mut out = Vec::new();
            write_varint64(&mut out, v);
            assert_eq!(out.len(), varint64_size(v));
            let mut r = Reader::new(&out);
            assert_eq!(r.read_varint64().unwrap(), v);
        }
    }

    #[test]
    fn truncated_varint_is_an_error() {
        let mut r = Reader::new(&[0x80]);
        assert!(r.read_varint32().is_err());
    }
}

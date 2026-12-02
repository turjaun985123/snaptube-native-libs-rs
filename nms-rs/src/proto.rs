//! The protobuf-wire parser behind opcodes `223` / `302`, recovered
//! in the 2026-12-02 workstream-3 pass (REA/Ghidra 12.2 decompile of
//! `FUN_0012667c`, ELF `0x2667C`, plus its two call wrappers
//! `FUN_00125144` / `FUN_001251c0` and the value setter
//! `FUN_00127f70`, ELF `0x27F70`).
//!
//! `FUN_0012667c` is a protobuf-c-style `message_unpack`: its first
//! argument is a message descriptor (field array of `0x48`-byte
//! descriptors: `id @ +0x8`, `label @ +0xC`, `type @ +0x10`,
//! `quantifier_offset @ +0x14`, `offset @ +0x18`,
//! `default_value @ +0x28`, `flags @ +0x30`; message size @ `+0x28`,
//! field count @ `+0x30`, field-number range map @ `+0x48/+0x50`).
//! It scans the buffer once (tag varints, wire types 0/1/2/5 only —
//! 3/4/6/7 are framing errors), then stores each field through the
//! setter, which *rejects a known field whose wire type does not
//! match its declared type* (a mismatch fails the whole unpack).
//! Unknown field numbers are collected, not rejected.
//!
//! The two descriptors were read out of `.data.rel.ro` (relocation
//! addends) in this pass:
//!
//! * **Outer** (descriptor struct @ ELF `0x48700`, via
//!   `FUN_00125144`): message size 96, 9 fields, ids 1–9, all
//!   label 3, flags 0 — id 1: type 0 @ `0x18`; id 2: type 0 @
//!   `0x1C`; **id 3: type 13 @ `0x20`**; id 4: type 14 (string) @
//!   `0x28`; id 5: type 13 @ `0x30`; **id 6: type 15 (bytes) @
//!   `0x38`** (`{len @ 0x38, data @ 0x40}`); id 7: type 3 @ `0x48`;
//!   id 8: type 3 @ `0x50`; id 9: type 14 (string) @ `0x58`.
//! * **Nested** (descriptor struct @ ELF `0x49738`, via
//!   `FUN_001251c0`): message size 48, 3 fields — **id 1: type 14
//!   (string) @ `0x18`**; id 2: type 0 @ `0x20`; id 3: type 3 @
//!   `0x28`.
//!
//! In this fork's type numbering (from the setter's switch), type
//! 0 and type 13 both take the *varint32* path (wire type 0; the
//! setter decodes at most 5 bytes: four 7-bit groups plus the fifth
//! byte shifted by 28 unmasked), type 3 is varint64 (wire 0),
//! type 14 is a length-delimited string (wire 2, copied out and
//! NUL-terminated), and type 15 is length-delimited bytes (wire 2).
//!
//! Only the caller-observable projection is modelled here: for the
//! outer message, field 3's stored `u32` and field 6's payload; for
//! the nested message, field 1's string bytes. Scalar fields are
//! single-store (label 3, flags bit 2 clear in the setter call), so
//! the *last* occurrence on the wire wins.

/// Scan a pass-1 varint starting at `pos`: at most `max` bytes, the
/// last of which must have its high bit clear. Returns the byte
/// count consumed, or `None` on truncation / non-termination.
fn scan_varint(bytes: &[u8], pos: usize, max: usize) -> Option<usize> {
    let mut n = 0;
    while n < max && pos + n < bytes.len() {
        let b = bytes[pos + n];
        n += 1;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

/// The setter's varint32 decode (`FUN_00127f70`, default / type-13
/// path): up to 5 bytes — bytes 0–3 contribute 7 bits each, byte 4
/// is shifted by 28 *unmasked*. Shorter inputs stop early.
fn varint32_value(data: &[u8]) -> u32 {
    let mut v: u32 = 0;
    for (i, &b) in data.iter().take(5).enumerate() {
        if i < 4 {
            v |= ((b & 0x7f) as u32) << (7 * i);
        } else {
            v |= (b as u32) << 28;
        }
    }
    v
}

/// One wire field, after framing has been validated.
struct WireField<'a> {
    id: u32,
    wire: u32,
    /// The field's value bytes (for wire 0: the varint bytes; for
    /// wire 2: the payload; for wires 1/5: the 8/4 raw bytes).
    data: &'a [u8],
}

/// Iterate the wire fields of `bytes`, applying the pass-1 framing
/// rules of `FUN_0012667c`. Returns `None` on any framing error
/// (field number 0, wire type 3/4/6/7, truncated or over-long
/// varint, length overrun).
fn wire_fields(bytes: &[u8]) -> Option<Vec<WireField<'_>>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        // Tag: a varint of at most 5 bytes (pass 1 caps the tag
        // scan at 5). Field number = tag >> 3, wire = tag & 7.
        let tag_len = scan_varint(bytes, pos, 5)?;
        let mut tag: u32 = 0;
        for (i, &b) in bytes[pos..pos + tag_len].iter().enumerate() {
            if i < 4 {
                tag |= ((b & 0x7f) as u32) << (7 * i);
            } else {
                tag |= (b as u32) << 28;
            }
        }
        let id = tag >> 3;
        let wire = tag & 7;
        if id == 0 {
            return None;
        }
        pos += tag_len;
        let data: &[u8] = match wire {
            0 => {
                let n = scan_varint(bytes, pos, 10)?;
                let d = &bytes[pos..pos + n];
                pos += n;
                d
            }
            1 => {
                if bytes.len() - pos < 8 {
                    return None;
                }
                let d = &bytes[pos..pos + 8];
                pos += 8;
                d
            }
            2 => {
                let n = scan_varint(bytes, pos, 5)?;
                let mut len: u64 = 0;
                for (i, &b) in bytes[pos..pos + n].iter().enumerate() {
                    len |= ((b & 0x7f) as u64) << (7 * i);
                }
                pos += n;
                if len > (bytes.len() - pos) as u64 {
                    return None;
                }
                let d = &bytes[pos..pos + len as usize];
                pos += len as usize;
                d
            }
            5 => {
                if bytes.len() - pos < 4 {
                    return None;
                }
                let d = &bytes[pos..pos + 4];
                pos += 4;
                d
            }
            _ => return None,
        };
        out.push(WireField { id, wire, data });
    }
    Some(out)
}

/// The caller-observable projection of the outer message
/// (descriptor @ ELF `0x48700`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OuterMessage {
    /// Field id 3 (type 13, varint32) stored at message `+0x20`;
    /// 0 when the field is absent (the message is zero-initialised
    /// before defaults are applied, and field 3 has no default).
    pub field3: u32,
    /// Field id 6 (type 15, bytes) payload at message `+0x38`;
    /// `None` when the field is absent.
    pub field6: Option<Vec<u8>>,
}

/// Parse `bytes` with the outer descriptor, as `FUN_00125144`
/// does for opcodes 223/302. `None` = the native unpack returned
/// NULL (framing error, or a known field with a mismatched wire
/// type — the setter rejects it and the unpack fails).
pub fn parse_outer(bytes: &[u8]) -> Option<OuterMessage> {
    let fields = wire_fields(bytes)?;
    let mut msg = OuterMessage::default();
    for f in fields {
        match f.id {
            // Types 0 / 13 (varint32): wire type 0 only.
            1 | 2 | 3 | 5 => {
                if f.wire != 0 {
                    return None;
                }
                if f.id == 3 {
                    msg.field3 = varint32_value(f.data);
                }
            }
            // Type 3 (varint64): wire type 0 only.
            7 | 8 => {
                if f.wire != 0 {
                    return None;
                }
            }
            // Types 14 (string) / 15 (bytes): wire type 2 only.
            4 | 9 => {
                if f.wire != 2 {
                    return None;
                }
            }
            6 => {
                if f.wire != 2 {
                    return None;
                }
                msg.field6 = Some(f.data.to_vec());
            }
            // Unknown field number: collected natively, no effect
            // on the projection.
            _ => {}
        }
    }
    Some(msg)
}

/// Parse `bytes` with the nested descriptor (ELF `0x49738`, via
/// `FUN_001251c0`) and return field id 1's string bytes — the
/// token string at nested-message `+0x18`, measured as a C string
/// (up to the first NUL). `None` = the native unpack returned
/// NULL, or the field is absent.
pub fn parse_nested_token(bytes: &[u8]) -> Option<Vec<u8>> {
    let fields = wire_fields(bytes)?;
    let mut token: Option<&[u8]> = None;
    for f in fields {
        match f.id {
            1 => {
                if f.wire != 2 {
                    return None;
                }
                token = Some(f.data);
            }
            2 | 3 => {
                if f.wire != 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    let raw = token?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Some(raw[..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn field_varint(id: u32, v: u64) -> Vec<u8> {
        let mut out = varint(((id as u64) << 3) | 0);
        out.extend(varint(v));
        out
    }

    fn field_bytes(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = varint(((id as u64) << 3) | 2);
        out.extend(varint(payload.len() as u64));
        out.extend(payload);
        out
    }

    #[test]
    fn outer_field3_varint() {
        assert_eq!(parse_outer(&field_varint(3, 0)).unwrap().field3, 0);
        assert_eq!(parse_outer(&field_varint(3, 7)).unwrap().field3, 7);
        // Absent field → zero-initialised slot.
        assert_eq!(parse_outer(&[]).unwrap().field3, 0);
        // Last occurrence wins (single-store scalar).
        let mut buf = field_varint(3, 5);
        buf.extend(field_varint(3, 0));
        assert_eq!(parse_outer(&buf).unwrap().field3, 0);
    }

    #[test]
    fn outer_field6_bytes_and_nested_token() {
        let nested = field_bytes(1, b"tok-abc");
        let outer = field_bytes(6, &nested);
        let msg = parse_outer(&outer).unwrap();
        assert_eq!(msg.field6.as_deref(), Some(nested.as_slice()));
        assert_eq!(
            parse_nested_token(&nested).unwrap(),
            b"tok-abc".to_vec()
        );
    }

    #[test]
    fn framing_and_wire_mismatch_fail() {
        // Field number 0.
        assert_eq!(parse_outer(&[0x00, 0x01]), None);
        // Wire type 3 (group) is a framing error in this parser.
        assert_eq!(parse_outer(&[0x1b, 0x01]), None);
        // Field 3 with wire type 2: the setter rejects it.
        assert_eq!(parse_outer(&field_bytes(3, b"x")), None);
        // Truncated varint.
        assert_eq!(parse_outer(&[0x18, 0x80]), None);
        // Length overrun.
        assert_eq!(parse_outer(&[0x32, 0x05, 0x01]), None);
        // Unknown fields are collected, not errors.
        let mut buf = field_varint(42, 123);
        buf.extend(field_varint(3, 1));
        assert_eq!(parse_outer(&buf).unwrap().field3, 1);
    }

    #[test]
    fn nested_token_c_string_measurement() {
        // Embedded NUL truncates, as strlen does natively.
        let nested = field_bytes(1, b"ab\0cd");
        assert_eq!(parse_nested_token(&nested).unwrap(), b"ab".to_vec());
        // Absent field 1 → None.
        assert_eq!(parse_nested_token(&field_varint(2, 1)), None);
    }
}

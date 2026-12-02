//! Compressed-block decoding for zstd frames (RFC 8878): FSE and
//! Huffman entropy decoding plus sequence execution.
//!
//! This module implements the decompression half of the zstd format
//! that the frame layer in `lib.rs` delegates to:
//!
//! * FSE table descriptions (normalized-count reading and decoding
//!   table construction, RFC 8878 Section 4.1.1),
//! * Huffman tree descriptions (direct weights and FSE-compressed
//!   weights, Section 4.2.1) and Huffman-coded literal streams
//!   (1-stream and 4-stream, Section 4.2.2),
//! * literals sections (Raw / RLE / Compressed / Treeless),
//! * sequence sections (predefined, RLE, FSE-described and repeated
//!   code tables) and sequence execution with repeat offsets
//!   (Sections 3.1.1.3.2, 3.1.1.4 and 3.1.1.5).
//!
//! Everything is written with explicit loops and checked arithmetic,
//! in keeping with the crate's `#![forbid(unsafe_code)]` rule.

use crate::{err, ErrorCode, Result};

fn corrupt<T>() -> Result<T> {
    Err(err(ErrorCode::CorruptionDetected))
}

// ---------------------------------------------------------------------
// Bit readers
// ---------------------------------------------------------------------

/// Forward (little-endian, LSB-first) bit reader, used for FSE table
/// descriptions. Reads past the end of the slice yield zero bits; the
/// caller validates the total number of bytes consumed.
struct FwdBits<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> FwdBits<'a> {
    fn new(data: &'a [u8]) -> FwdBits<'a> {
        FwdBits { data, bit_pos: 0 }
    }

    fn bit_at(&self, idx: usize) -> u32 {
        let byte_idx = idx >> 3;
        if byte_idx >= self.data.len() {
            return 0;
        }
        ((self.data[byte_idx] >> (idx & 7)) & 1) as u32
    }

    fn read(&mut self, n: u32) -> u32 {
        let mut value: u32 = 0;
        let mut i: u32 = 0;
        while i < n {
            value |= self.bit_at(self.bit_pos + i as usize) << i;
            i += 1;
        }
        self.bit_pos += n as usize;
        value
    }

    fn peek(&self, n: u32) -> u32 {
        let mut value: u32 = 0;
        let mut i: u32 = 0;
        while i < n {
            value |= self.bit_at(self.bit_pos + i as usize) << i;
            i += 1;
        }
        value
    }

    fn bytes_consumed(&self) -> usize {
        (self.bit_pos + 7) >> 3
    }
}

/// Reverse bit reader for FSE and Huffman streams. The stream's last
/// byte holds a sentinel 1 bit; useful bits are consumed from just
/// below the sentinel downwards. Reading more bits than remain yields
/// zero bits and drives `remaining` negative, which callers treat as
/// the overflow condition (mirroring `BIT_DStream_overflow`).
struct RevBits<'a> {
    data: &'a [u8],
    remaining: i64,
}

impl<'a> RevBits<'a> {
    fn new(data: &'a [u8]) -> Result<RevBits<'a>> {
        if data.is_empty() {
            return corrupt();
        }
        let last = data[data.len() - 1];
        if last == 0 {
            return corrupt();
        }
        // Index of the highest set bit in the last byte = sentinel.
        let sentinel: i64 = 31 - (last as u32).leading_zeros() as i64;
        let remaining: i64 = (data.len() as i64 - 1) * 8 + sentinel;
        Ok(RevBits { data, remaining })
    }

    fn bit_at(&self, idx: i64) -> u32 {
        if idx < 0 {
            return 0;
        }
        let byte_idx = (idx >> 3) as usize;
        if byte_idx >= self.data.len() {
            return 0;
        }
        ((self.data[byte_idx] >> (idx & 7)) & 1) as u32
    }

    fn read(&mut self, n: u32) -> u32 {
        let mut value: u32 = 0;
        let mut i: u32 = 0;
        while i < n {
            self.remaining -= 1;
            value = (value << 1) | self.bit_at(self.remaining);
            i += 1;
        }
        value
    }

    fn peek(&self, n: u32) -> u32 {
        let mut probe = RevBits {
            data: self.data,
            remaining: self.remaining,
        };
        probe.read(n)
    }
}

// ---------------------------------------------------------------------
// FSE decoding tables
// ---------------------------------------------------------------------

/// One FSE decoding table: for each state, the symbol it decodes and
/// how to compute the next state (`baseline + read(nb_bits)`).
#[derive(Debug, Clone)]
pub struct FseTable {
    pub table_log: u32,
    pub symbol: Vec<u16>,
    pub nb_bits: Vec<u8>,
    pub baseline: Vec<u32>,
}

/// Read an FSE normalized-count description (RFC 8878 Section 4.1.1)
/// from the front of `data`. Returns the counts (entries in
/// `-1..=table_size`, where -1 means "less than 1"), the table log,
/// and the number of bytes consumed.
fn read_ncount(data: &[u8], max_log: u32, max_symbol: usize) -> Result<(Vec<i32>, u32, usize)> {
    if data.is_empty() {
        return corrupt();
    }
    let mut br = FwdBits::new(data);
    let table_log: u32 = br.read(4) + 5;
    if table_log > max_log {
        return Err(err(ErrorCode::TableLogTooLarge));
    }
    let table_size: i64 = 1i64 << table_log;
    let mut counts: Vec<i32> = vec![0; max_symbol + 2];
    let mut remaining: i64 = table_size + 1;
    let mut threshold: i64 = table_size;
    let mut nb_bits: u32 = table_log + 1;
    let mut charnum: usize = 0;
    let mut previous0 = false;
    loop {
        if remaining <= 1 || charnum > max_symbol {
            break;
        }
        if previous0 {
            previous0 = false;
            // 2-bit repeat flags: each tells how many zero probabilities
            // follow; a value of 3 chains another flag.
            loop {
                let r = br.read(2);
                let mut k: u32 = 0;
                while k < r {
                    if charnum > max_symbol {
                        return corrupt();
                    }
                    counts[charnum] = 0;
                    charnum += 1;
                    k += 1;
                }
                if r < 3 {
                    break;
                }
            }
            if charnum > max_symbol {
                break;
            }
        }
        let max: i64 = 2 * threshold - 1 - remaining;
        let low: i64 = br.peek(nb_bits - 1) as i64;
        let value: i64 = if low < max {
            br.read(nb_bits - 1) as i64
        } else {
            let v: u32 = br.read(nb_bits);
            let low_part: i64 = (v as i64) & (threshold - 1);
            let msb: i64 = ((v >> (nb_bits - 1)) & 1) as i64;
            low_part + msb * (threshold - max)
        };
        let count: i64 = value - 1;
        if count < -1 {
            return corrupt();
        }
        counts[charnum] = count as i32;
        charnum += 1;
        if count < 0 {
            remaining -= -count;
        } else {
            remaining -= count;
        }
        previous0 = count == 0;
        if remaining < threshold {
            if remaining <= 1 {
                break;
            }
            // Recompute nb_bits / threshold from remaining, as in the
            // reference reader: threshold becomes the largest power of
            // two not exceeding remaining.
            let mut hb: u32 = 0;
            let mut t: i64 = remaining;
            while t > 1 {
                t >>= 1;
                hb += 1;
            }
            nb_bits = hb + 1;
            threshold = 1i64 << (nb_bits - 1);
        }
    }
    if remaining != 1 {
        return corrupt();
    }
    if charnum > max_symbol + 1 {
        return corrupt();
    }
    let used = br.bytes_consumed();
    if used > data.len() {
        return corrupt();
    }
    counts.truncate(charnum);
    Ok((counts, table_log, used))
}

/// Build an FSE decoding table from normalized counts (RFC 8878
/// Section 4.1.1, table-building half).
fn build_fse_table(counts: &[i32], table_log: u32) -> FseTable {
    let size: usize = 1usize << table_log;
    let mut symbol: Vec<u16> = vec![0; size];
    let mut symbol_next: Vec<u32> = vec![0; counts.len()];
    let mut high: i64 = size as i64 - 1;
    let mut s: usize = 0;
    while s < counts.len() {
        let c = counts[s];
        if c == -1 {
            symbol[high as usize] = s as u16;
            high -= 1;
            symbol_next[s] = 1;
        } else if c > 0 {
            symbol_next[s] = c as u32;
        }
        s += 1;
    }
    // Spread the remaining symbols with the FSE step function,
    // skipping cells already taken by "less than 1" symbols.
    let step: usize = (size >> 1) + (size >> 3) + 3;
    let mask: usize = size - 1;
    let mut pos: usize = 0;
    let mut s2: usize = 0;
    while s2 < counts.len() {
        let c = counts[s2];
        if c > 0 {
            let mut i: i32 = 0;
            while i < c {
                symbol[pos] = s2 as u16;
                pos = (pos + step) & mask;
                while (pos as i64) > high {
                    pos = (pos + step) & mask;
                }
                i += 1;
            }
        }
        s2 += 1;
    }
    // Assign nb_bits / baseline in natural state order.
    let mut nb_bits: Vec<u8> = vec![0; size];
    let mut baseline: Vec<u32> = vec![0; size];
    let mut u: usize = 0;
    while u < size {
        let sym = symbol[u] as usize;
        let next_state = symbol_next[sym];
        symbol_next[sym] += 1;
        let mut hb: u32 = 0;
        let mut t: u32 = next_state;
        while t > 1 {
            t >>= 1;
            hb += 1;
        }
        let nb = table_log - hb;
        nb_bits[u] = nb as u8;
        baseline[u] = (next_state << nb) - size as u32;
        u += 1;
    }
    FseTable {
        table_log,
        symbol,
        nb_bits,
        baseline,
    }
}

fn fse_table_from_stream(data: &[u8], max_log: u32, max_symbol: usize) -> Result<(FseTable, usize)> {
    let (counts, table_log, used) = read_ncount(data, max_log, max_symbol)?;
    Ok((build_fse_table(&counts, table_log), used))
}

// ---------------------------------------------------------------------
// Huffman decoding tables
// ---------------------------------------------------------------------

/// Huffman decoding table as a flat lookup indexed by the next
/// `max_bits` bits of the stream (in stream order, first bit read is
/// the most significant bit of the index).
#[derive(Debug, Clone)]
pub struct HufTable {
    pub max_bits: u32,
    pub symbol: Vec<u8>,
    pub nb_bits: Vec<u8>,
}

/// Build a Huffman decoding table from the listed weights (for symbols
/// `0..weights.len()`); the final symbol's weight is deduced by
/// completing the total to a power of two (RFC 8878 Section 4.2.1).
fn huf_table_from_weights(weights: &[u8]) -> Result<HufTable> {
    if weights.len() + 1 > 256 {
        return corrupt();
    }
    let mut total: u64 = 0;
    let mut i: usize = 0;
    while i < weights.len() {
        let w = weights[i];
        if w > 15 {
            return corrupt();
        }
        if w > 0 {
            total += 1u64 << (w - 1);
        }
        i += 1;
    }
    if total == 0 {
        return corrupt();
    }
    // table_log = highbit(total) + 1; this is Max_Number_of_Bits.
    let mut hb: u32 = 0;
    let mut t: u64 = total;
    while t > 1 {
        t >>= 1;
        hb += 1;
    }
    let table_log: u32 = hb + 1;
    if table_log > 11 {
        return Err(err(ErrorCode::TableLogTooLarge));
    }
    let rest: u64 = (1u64 << table_log) - total;
    if rest == 0 || (rest & (rest - 1)) != 0 {
        return corrupt();
    }
    let mut hb2: u32 = 0;
    let mut t2: u64 = rest;
    while t2 > 1 {
        t2 >>= 1;
        hb2 += 1;
    }
    let last_weight: u8 = (hb2 + 1) as u8;
    let mut all_weights: Vec<u8> = Vec::with_capacity(weights.len() + 1);
    all_weights.extend_from_slice(weights);
    all_weights.push(last_weight);
    // Validity check mirrored from the reference: the number of
    // weight-1 symbols (longest codes) must be even and at least 2.
    let mut rank1: u32 = 0;
    let mut j: usize = 0;
    while j < all_weights.len() {
        if all_weights[j] == 1 {
            rank1 += 1;
        }
        j += 1;
    }
    if rank1 < 2 || (rank1 & 1) != 0 {
        return corrupt();
    }
    let max_bits: u32 = table_log;
    let mut num_bits: Vec<u32> = vec![0; all_weights.len()];
    let mut j2: usize = 0;
    while j2 < all_weights.len() {
        if all_weights[j2] > 0 {
            num_bits[j2] = max_bits + 1 - all_weights[j2] as u32;
        }
        j2 += 1;
    }
    // Canonical code assignment: symbols sorted by (weight ascending,
    // symbol ascending) receive sequential codes.
    let mut order: Vec<usize> = Vec::new();
    let mut j3: usize = 0;
    while j3 < all_weights.len() {
        if num_bits[j3] > 0 {
            order.push(j3);
        }
        j3 += 1;
    }
    // Simple insertion sort by (weight, symbol); at most 256 entries.
    let mut a: usize = 1;
    while a < order.len() {
        let mut b: usize = a;
        while b > 0 {
            let prev = order[b - 1];
            let cur = order[b];
            let prev_key = (max_bits + 1 - num_bits[prev], prev);
            let cur_key = (max_bits + 1 - num_bits[cur], cur);
            if prev_key <= cur_key {
                break;
            }
            order[b - 1] = cur;
            order[b] = prev;
            b -= 1;
        }
        a += 1;
    }
    let size: usize = 1usize << max_bits;
    let mut table_symbol: Vec<u8> = vec![0; size];
    let mut table_nb: Vec<u8> = vec![0; size];
    let mut code: u32 = 0;
    let mut prev_len: u32 = num_bits[order[0]];
    let mut idx: usize = 0;
    while idx < order.len() {
        let sym = order[idx];
        let len = num_bits[sym];
        if idx > 0 && len < prev_len {
            code >>= prev_len - len;
        }
        if code >= (1u32 << len) {
            return corrupt();
        }
        let start: usize = (code as usize) << (max_bits - len);
        let span: usize = 1usize << (max_bits - len);
        let mut k: usize = 0;
        while k < span {
            table_symbol[start + k] = sym as u8;
            table_nb[start + k] = len as u8;
            k += 1;
        }
        code += 1;
        prev_len = len;
        idx += 1;
    }
    Ok(HufTable {
        max_bits,
        symbol: table_symbol,
        nb_bits: table_nb,
    })
}

/// Decode an FSE-compressed Huffman weights stream with the two
/// interleaved states, following the reference `FSE_decompress` tail
/// rhythm: alternate decode+update between the two states, checking
/// for bitstream overflow after each symbol; on overflow, decode one
/// last symbol from the other state and stop.
fn fse_decode_weights(table: &FseTable, stream: &[u8]) -> Result<Vec<u8>> {
    let mut br = RevBits::new(stream)?;
    let mut s1: usize = br.read(table.table_log) as usize;
    let mut s2: usize = br.read(table.table_log) as usize;
    let mut weights: Vec<u8> = Vec::new();
    loop {
        if weights.len() > 255 {
            return corrupt();
        }
        weights.push(table.symbol[s1] as u8);
        s1 = (table.baseline[s1] + br.read(table.nb_bits[s1] as u32)) as usize;
        if br.remaining < 0 {
            weights.push(table.symbol[s2] as u8);
            break;
        }
        if weights.len() > 255 {
            return corrupt();
        }
        weights.push(table.symbol[s2] as u8);
        s2 = (table.baseline[s2] + br.read(table.nb_bits[s2] as u32)) as usize;
        if br.remaining < 0 {
            weights.push(table.symbol[s1] as u8);
            break;
        }
    }
    if weights.len() > 255 {
        return corrupt();
    }
    Ok(weights)
}

/// Read a Huffman tree description (RFC 8878 Section 4.2.1) from the
/// front of `data`. Returns the table and bytes consumed.
fn huf_read_tree(data: &[u8]) -> Result<(HufTable, usize)> {
    if data.is_empty() {
        return corrupt();
    }
    let header = data[0];
    if header >= 128 {
        // Direct representation: one 4-bit weight per symbol, first
        // weight in the high nibble.
        let n: usize = (header - 127) as usize;
        let nbytes: usize = (n + 1) / 2;
        if 1 + nbytes > data.len() {
            return corrupt();
        }
        let mut weights: Vec<u8> = Vec::with_capacity(n);
        let mut i: usize = 0;
        while i < n {
            let byte = data[1 + i / 2];
            if i % 2 == 0 {
                weights.push(byte >> 4);
            } else {
                weights.push(byte & 0x0F);
            }
            i += 1;
        }
        let table = huf_table_from_weights(&weights)?;
        Ok((table, 1 + nbytes))
    } else {
        // FSE-compressed weights; header is the stream size in bytes.
        let fse_size: usize = header as usize;
        if fse_size == 0 || 1 + fse_size > data.len() {
            return corrupt();
        }
        let stream = &data[1..1 + fse_size];
        let (ftable, used) = fse_table_from_stream(stream, 6, 255)?;
        let weights = fse_decode_weights(&ftable, &stream[used..])?;
        let table = huf_table_from_weights(&weights)?;
        Ok((table, 1 + fse_size))
    }
}

/// Decode one Huffman-coded stream into exactly `regen` symbols. The
/// stream must be consumed exactly.
fn huf_decode_stream(table: &HufTable, data: &[u8], regen: usize) -> Result<Vec<u8>> {
    let mut br = RevBits::new(data)?;
    let mut out: Vec<u8> = Vec::with_capacity(regen);
    let mut i: usize = 0;
    while i < regen {
        let idx = br.peek(table.max_bits) as usize;
        let nb = table.nb_bits[idx] as u32;
        if nb == 0 {
            return corrupt();
        }
        br.read(nb);
        out.push(table.symbol[idx]);
        i += 1;
    }
    if br.remaining != 0 {
        return corrupt();
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Sequence code tables
// ---------------------------------------------------------------------

const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: [u32; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: [u32; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const LL_DEFAULT: [i32; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1,
    1, -1, -1, -1, -1,
];
const ML_DEFAULT: [i32; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OF_DEFAULT: [i32; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

/// A sequence-code decoding table: either an FSE table or a single
/// repeated symbol (RLE mode).
#[derive(Debug, Clone)]
pub enum SeqTable {
    Fse(FseTable),
    Rle(u16),
}

impl SeqTable {
    fn symbol(&self, state: usize) -> u16 {
        match self {
            SeqTable::Fse(t) => t.symbol[state],
            SeqTable::Rle(s) => *s,
        }
    }

    fn init_state(&self, br: &mut RevBits) -> usize {
        match self {
            SeqTable::Fse(t) => br.read(t.table_log) as usize,
            SeqTable::Rle(_) => 0,
        }
    }

    fn update(&self, state: usize, br: &mut RevBits) -> usize {
        match self {
            SeqTable::Fse(t) => {
                (t.baseline[state] + br.read(t.nb_bits[state] as u32)) as usize
            }
            SeqTable::Rle(_) => state,
        }
    }
}

/// Per-frame decoder state carried across blocks: repeat offsets, the
/// previous Huffman tree (for Treeless literals), and the previous
/// sequence-code tables (for Repeat mode).
#[derive(Debug, Clone)]
pub struct FrameState {
    pub rep: [u32; 3],
    pub huf: Option<HufTable>,
    pub ll: Option<SeqTable>,
    pub of: Option<SeqTable>,
    pub ml: Option<SeqTable>,
}

impl FrameState {
    pub fn new() -> FrameState {
        FrameState {
            rep: [1, 4, 8],
            huf: None,
            ll: None,
            of: None,
            ml: None,
        }
    }
}

impl Default for FrameState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeqKind {
    Ll,
    Of,
    Ml,
}

fn seq_table_for_mode(
    mode: u32,
    data: &[u8],
    pos: usize,
    kind: SeqKind,
    prev: &Option<SeqTable>,
) -> Result<(SeqTable, usize)> {
    let (max_log, max_symbol): (u32, usize) = match kind {
        SeqKind::Ll => (9, 35),
        SeqKind::Ml => (9, 52),
        SeqKind::Of => (8, 31),
    };
    match mode {
        0 => {
            // Predefined distribution.
            let (counts, log): (&[i32], u32) = match kind {
                SeqKind::Ll => (&LL_DEFAULT[..], 6),
                SeqKind::Ml => (&ML_DEFAULT[..], 6),
                SeqKind::Of => (&OF_DEFAULT[..], 5),
            };
            Ok((SeqTable::Fse(build_fse_table(counts, log)), pos))
        }
        1 => {
            // RLE: one byte naming the symbol used for every sequence.
            if pos >= data.len() {
                return corrupt();
            }
            let s = data[pos] as u16;
            if (s as usize) > max_symbol {
                return corrupt();
            }
            Ok((SeqTable::Rle(s), pos + 1))
        }
        2 => {
            let (table, used) = fse_table_from_stream(&data[pos..], max_log, max_symbol)?;
            Ok((SeqTable::Fse(table), pos + used))
        }
        _ => {
            // Repeat mode: reuse the previous block's table.
            match prev {
                Some(t) => Ok((t.clone(), pos)),
                None => corrupt(),
            }
        }
    }
}

// ---------------------------------------------------------------------
// Literals section
// ---------------------------------------------------------------------

/// Decode the literals section at the front of a compressed block's
/// content. Returns the regenerated literals and the number of block
/// bytes consumed (header + content).
fn decode_literals(
    content: &[u8],
    state: &mut FrameState,
    block_limit: usize,
) -> Result<(Vec<u8>, usize)> {
    if content.is_empty() {
        return corrupt();
    }
    let b0 = content[0];
    let lit_type = b0 & 0x03;
    if lit_type == 0 || lit_type == 1 {
        // Raw or RLE literals: only Regenerated_Size is stored.
        let sf = (b0 >> 2) & 0x03;
        let (regen, hdr): (usize, usize) = if sf == 0 || sf == 2 {
            ((b0 >> 3) as usize, 1)
        } else if sf == 1 {
            if content.len() < 2 {
                return corrupt();
            }
            (((b0 >> 4) as usize) + ((content[1] as usize) << 4), 2)
        } else {
            if content.len() < 3 {
                return corrupt();
            }
            (
                ((b0 >> 4) as usize)
                    + ((content[1] as usize) << 4)
                    + ((content[2] as usize) << 12),
                3,
            )
        };
        if regen > block_limit {
            return corrupt();
        }
        if lit_type == 0 {
            if hdr + regen > content.len() {
                return corrupt();
            }
            return Ok((content[hdr..hdr + regen].to_vec(), hdr + regen));
        }
        if hdr + 1 > content.len() {
            return corrupt();
        }
        return Ok((vec![content[hdr]; regen], hdr + 1));
    }
    // Compressed or Treeless literals: both Regenerated_Size and
    // Compressed_Size are stored, in 10/10, 14/14 or 18/18 bits.
    let sf = (b0 >> 2) & 0x03;
    let (regen, csize, streams, hdr): (usize, usize, usize, usize) = match sf {
        0 => {
            if content.len() < 3 {
                return corrupt();
            }
            let v: u32 =
                (b0 as u32) | ((content[1] as u32) << 8) | ((content[2] as u32) << 16);
            (
                ((v >> 4) & 0x3FF) as usize,
                ((v >> 14) & 0x3FF) as usize,
                1,
                3,
            )
        }
        1 => {
            if content.len() < 3 {
                return corrupt();
            }
            let v: u32 =
                (b0 as u32) | ((content[1] as u32) << 8) | ((content[2] as u32) << 16);
            (
                ((v >> 4) & 0x3FF) as usize,
                ((v >> 14) & 0x3FF) as usize,
                4,
                3,
            )
        }
        2 => {
            if content.len() < 4 {
                return corrupt();
            }
            let v: u32 = (b0 as u32)
                | ((content[1] as u32) << 8)
                | ((content[2] as u32) << 16)
                | ((content[3] as u32) << 24);
            (
                ((v >> 4) & 0x3FFF) as usize,
                ((v >> 18) & 0x3FFF) as usize,
                4,
                4,
            )
        }
        _ => {
            if content.len() < 5 {
                return corrupt();
            }
            let v: u64 = (b0 as u64)
                | ((content[1] as u64) << 8)
                | ((content[2] as u64) << 16)
                | ((content[3] as u64) << 24)
                | ((content[4] as u64) << 32);
            (
                ((v >> 4) & 0x3FFFF) as usize,
                ((v >> 22) & 0x3FFFF) as usize,
                4,
                5,
            )
        }
    };
    if regen > block_limit {
        return corrupt();
    }
    if hdr + csize > content.len() {
        return corrupt();
    }
    let section = &content[hdr..hdr + csize];
    let (table, streams_data): (HufTable, &[u8]) = if lit_type == 2 {
        let (table, tused) = huf_read_tree(section)?;
        let streams_data = &section[tused..];
        state.huf = Some(table.clone());
        (table, streams_data)
    } else {
        match &state.huf {
            Some(table) => (table.clone(), section),
            None => return corrupt(),
        }
    };
    let literals: Vec<u8> = if streams == 1 {
        if regen == 0 {
            Vec::new()
        } else {
            huf_decode_stream(&table, streams_data, regen)?
        }
    } else {
        // 4 streams with a 6-byte jump table.
        if streams_data.len() < 6 {
            return corrupt();
        }
        let s1: usize = (streams_data[0] as usize) | ((streams_data[1] as usize) << 8);
        let s2: usize = (streams_data[2] as usize) | ((streams_data[3] as usize) << 8);
        let s3: usize = (streams_data[4] as usize) | ((streams_data[5] as usize) << 8);
        let total: usize = streams_data.len() - 6;
        if s1 + s2 + s3 > total {
            return corrupt();
        }
        let s4: usize = total - s1 - s2 - s3;
        let sizes: [usize; 4] = [s1, s2, s3, s4];
        let per: usize = (regen + 3) / 4;
        let mut out: Vec<u8> = Vec::with_capacity(regen);
        let mut off: usize = 6;
        let mut i: usize = 0;
        while i < 4 {
            let n: usize = if i < 3 {
                per
            } else {
                if regen < 3 * per {
                    return corrupt();
                }
                regen - 3 * per
            };
            if off + sizes[i] > streams_data.len() {
                return corrupt();
            }
            let part = huf_decode_stream(&table, &streams_data[off..off + sizes[i]], n)?;
            out.extend_from_slice(&part);
            off += sizes[i];
            i += 1;
        }
        out
    };
    if literals.len() != regen {
        return corrupt();
    }
    Ok((literals, hdr + csize))
}

// ---------------------------------------------------------------------
// Sequences section and execution
// ---------------------------------------------------------------------

/// Decode and execute the sequences section of a compressed block,
/// appending the block's regenerated content to `out`.
/// `frame_start` is the index in `out` where the current frame's
/// content began; matches may not reach before it.
#[allow(clippy::too_many_arguments)]
fn decode_sequences(
    content: &[u8],
    used: usize,
    state: &mut FrameState,
    literals: &[u8],
    out: &mut Vec<u8>,
    frame_start: usize,
    window_size: u64,
    block_limit: usize,
) -> Result<()> {
    let seq_data = &content[used..];
    let block_start = out.len();
    if seq_data.is_empty() {
        return corrupt();
    }
    let b0 = seq_data[0];
    let (nseq, hdr_used): (usize, usize) = if b0 == 0 {
        (0, 1)
    } else if b0 < 128 {
        (b0 as usize, 1)
    } else if b0 < 255 {
        if seq_data.len() < 2 {
            return corrupt();
        }
        ((((b0 - 128) as usize) << 8) + seq_data[1] as usize, 2)
    } else {
        if seq_data.len() < 3 {
            return corrupt();
        }
        (
            seq_data[1] as usize + ((seq_data[2] as usize) << 8) + 0x7F00,
            3,
        )
    };
    if nseq == 0 {
        out.extend_from_slice(literals);
        return Ok(());
    }
    if hdr_used >= seq_data.len() {
        return corrupt();
    }
    let modes = seq_data[hdr_used];
    if modes & 0x03 != 0 {
        return corrupt();
    }
    let mut pos: usize = hdr_used + 1;
    let ll_mode = (modes >> 6) & 0x03;
    let of_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;
    let (ll_t, next) = seq_table_for_mode(ll_mode as u32, seq_data, pos, SeqKind::Ll, &state.ll)?;
    pos = next;
    let (of_t, next) = seq_table_for_mode(of_mode as u32, seq_data, pos, SeqKind::Of, &state.of)?;
    pos = next;
    let (ml_t, next) = seq_table_for_mode(ml_mode as u32, seq_data, pos, SeqKind::Ml, &state.ml)?;
    pos = next;
    state.ll = Some(ll_t.clone());
    state.of = Some(of_t.clone());
    state.ml = Some(ml_t.clone());

    let stream = &seq_data[pos..];
    let mut br = RevBits::new(stream)?;
    let mut ll_s = ll_t.init_state(&mut br);
    let mut of_s = of_t.init_state(&mut br);
    let mut ml_s = ml_t.init_state(&mut br);
    let mut lit_pos: usize = 0;
    let mut i: usize = 0;
    while i < nseq {
        let of_code = of_t.symbol(of_s);
        let ml_code = ml_t.symbol(ml_s);
        let ll_code = ll_t.symbol(ll_s);
        if ll_code > 35 || ml_code > 52 || of_code > 31 {
            return corrupt();
        }
        let offset_value: u32 =
            (1u32 << of_code) + br.read(of_code as u32);
        let ml: usize =
            (ML_BASE[ml_code as usize] + br.read(ML_BITS[ml_code as usize])) as usize;
        let ll: usize =
            (LL_BASE[ll_code as usize] + br.read(LL_BITS[ll_code as usize])) as usize;
        if lit_pos + ll > literals.len() {
            return corrupt();
        }
        out.extend_from_slice(&literals[lit_pos..lit_pos + ll]);
        lit_pos += ll;
        // Resolve the offset, maintaining the repeat-offset history
        // (RFC 8878 Section 3.1.1.5).
        let offset: u32 = resolve_offset(state, offset_value, ll)?;
        let cur: usize = out.len() - frame_start;
        if (offset as usize) > cur {
            return corrupt();
        }
        if window_size > 0 && (offset as u64) > window_size {
            return corrupt();
        }
        if out.len() - block_start + ml > block_limit {
            return corrupt();
        }
        // Match copy; overlapping matches repeat the pattern.
        let srcpos: usize = out.len() - offset as usize;
        let mut k: usize = 0;
        while k < ml {
            let byte = out[srcpos + k];
            out.push(byte);
            k += 1;
        }
        if i + 1 != nseq {
            ll_s = ll_t.update(ll_s, &mut br);
            ml_s = ml_t.update(ml_s, &mut br);
            of_s = of_t.update(of_s, &mut br);
        }
        i += 1;
    }
    if br.remaining != 0 {
        return corrupt();
    }
    out.extend_from_slice(&literals[lit_pos..]);
    if out.len() - block_start > block_limit {
        return corrupt();
    }
    Ok(())
}

/// Resolve an offset value to a real offset, updating the frame's
/// repeat-offset history (most-recent first).
fn resolve_offset(state: &mut FrameState, offset_value: u32, ll: usize) -> Result<u32> {
    let rep = state.rep;
    let offset: u32;
    if offset_value > 3 {
        offset = offset_value - 3;
        state.rep = [offset, rep[0], rep[1]];
    } else if ll == 0 {
        // Repeat offsets are shifted by one when there are no
        // literals: 1 -> rep2, 2 -> rep3, 3 -> rep1 - 1 (a new
        // offset, pushed onto the history).
        if offset_value == 3 {
            if rep[0] <= 1 {
                return corrupt();
            }
            offset = rep[0] - 1;
            state.rep = [offset, rep[0], rep[1]];
        } else if offset_value == 1 {
            offset = rep[1];
            state.rep = [offset, rep[0], rep[2]];
        } else {
            // offset_value == 2 (0 cannot occur: offset values are >= 1)
            offset = rep[2];
            state.rep = [offset, rep[0], rep[1]];
        }
    } else {
        if offset_value == 1 {
            offset = rep[0];
        } else if offset_value == 2 {
            offset = rep[1];
            state.rep = [offset, rep[0], rep[2]];
        } else {
            // offset_value == 3
            offset = rep[2];
            state.rep = [offset, rep[0], rep[1]];
        }
    }
    if offset == 0 {
        return corrupt();
    }
    Ok(offset)
}

// ---------------------------------------------------------------------
// Compressed block entry point
// ---------------------------------------------------------------------

/// Decode one Compressed block (block type 2) whose content is
/// `content`, appending its regenerated bytes to `out`.
pub fn decode_compressed_block(
    content: &[u8],
    state: &mut FrameState,
    out: &mut Vec<u8>,
    frame_start: usize,
    window_size: u64,
    block_limit: usize,
) -> Result<()> {
    let (literals, used) = decode_literals(content, state, block_limit)?;
    decode_sequences(
        content,
        used,
        state,
        &literals,
        out,
        frame_start,
        window_size,
        block_limit,
    )
}

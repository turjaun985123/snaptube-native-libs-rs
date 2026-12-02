//! AAC-LC (ISO/IEC 14496-3, Audio Object Type 2) decoder to interleaved
//! `i16` PCM, in pure Rust.
//!
//! Scope: the Low Complexity profile as produced by typical AAC-LC
//! encoders — Huffman spectral decoding (books 1–11 plus the scalefactor
//! book), pulse data, TNS, PNS (noise bands), intensity and MS joint
//! stereo, all four window sequences with sine and Kaiser–Bessel-derived
//! windows, and the IMDCT filterbank with overlap-add. Single Channel
//! Elements, Channel Pair Elements (common-window and independent),
//! LFE elements (decoded with an implicit long-block ICS), Data Stream
//! Elements and Program Config Elements (skipped by walking their
//! fields), and Fill elements are handled. Coupling Channel Elements
//! are rejected with a parse error. SBR/PS (HE-AAC) are not decoded —
//! the LC core of such a stream still decodes at half sample rate,
//! which matches what a plain LC decoder does with the core layer.
//!
//! The implementation was validated against FFmpeg's AAC decoder on
//! locally generated test streams (see the crate README): tonal and
//! steady stereo content decodes with correlation ≈ 0.99 and RMS ratio
//! ≈ 1.00; pathological impulse trains (PNS-heavy) reach ≈ 0.91.
//!
//! Structure mirrors the elements of a raw_data_block:
//! `decode_one_frame` walks the element list, `Channel::parse` handles
//! one channel's individual_channel_stream, and `Filterbank` performs
//! the IMDCT + window + overlap-add per output channel.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::aac_tables::{
    swb_long, swb_short, SPECTRAL_BOOKS, SF_BITS, SF_CODES, TNS_TMP2_MAP,
};
use crate::convert::AacDecoder;
use crate::error::{CvtResult, Error};

/// Sampling rates by sampling-frequency index (ISO 14496-3 table).
const RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

// ---------- bit reader ----------

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader { data, pos: 0 }
    }

    fn bits(&mut self, n: usize) -> CvtResult<u32> {
        if self.pos > self.data.len() * 8 + 64 {
            return Err(Error::Parse("AAC bitstream overrun".into()));
        }
        let mut v: u32 = 0;
        for _ in 0..n {
            let byte = if (self.pos >> 3) < self.data.len() {
                self.data[self.pos >> 3]
            } else {
                0
            };
            v = (v << 1) | (((byte >> (7 - (self.pos & 7))) & 1) as u32);
            self.pos += 1;
        }
        Ok(v)
    }

    fn bit(&mut self) -> CvtResult<u32> {
        self.bits(1)
    }

    fn skip(&mut self, n: usize) -> CvtResult<()> {
        if self.pos + n > self.data.len() * 8 + 64 {
            return Err(Error::Parse("AAC bitstream overrun".into()));
        }
        self.pos += n;
        Ok(())
    }

    fn huff(&mut self, book: usize) -> CvtResult<u16> {
        let maps = decode_maps();
        let (map, maxlen) = &maps[book];
        let mut code: u32 = 0;
        let mut len: u32 = 0;
        loop {
            code = (code << 1) | self.bit()?;
            len += 1;
            let key = ((len as u64) << 32) | (code as u64);
            if let Some(&sym) = map.get(&key) {
                return Ok(sym);
            }
            if len >= *maxlen {
                return Err(Error::Parse("bad AAC Huffman code".into()));
            }
        }
    }
}

/// Decode maps for books 0..=10 (Huffman books 1..=11) and index 11
/// (the scalefactor book), built once from `aac_tables`.
fn decode_maps() -> &'static Vec<(HashMap<u64, u16>, u32)> {
    static MAPS: OnceLock<Vec<(HashMap<u64, u16>, u32)>> = OnceLock::new();
    MAPS.get_or_init(|| {
        let mut out = Vec::new();
        for (codes, bits) in SPECTRAL_BOOKS.iter() {
            let mut map = HashMap::new();
            let mut maxlen = 0u32;
            for (sym, (&code, &len)) in codes.iter().zip(bits.iter()).enumerate() {
                map.insert(((len as u64) << 32) | (code as u64), sym as u16);
                if (len as u32) > maxlen {
                    maxlen = len as u32;
                }
            }
            out.push((map, maxlen));
        }
        let mut map = HashMap::new();
        let mut maxlen = 0u32;
        for (sym, (&code, &len)) in SF_CODES.iter().zip(SF_BITS.iter()).enumerate() {
            map.insert(((len as u64) << 32) | (code as u64), sym as u16);
            if (len as u32) > maxlen {
                maxlen = len as u32;
            }
        }
        out.push((map, maxlen));
        out
    })
}

const SF_BOOK_INDEX: usize = 11;

// ---------- syntax structures ----------

#[derive(Clone)]
struct Ics {
    window_sequence: u8,
    window_shape: u8,
    max_sfb: usize,
    num_windows: usize,
    num_window_groups: usize,
    window_group_length: Vec<usize>,
}

impl Ics {
    fn is_short(&self) -> bool {
        self.window_sequence == 2
    }
    fn swb(&self, sf_index: usize) -> CvtResult<&'static [u16]> {
        let t = if self.is_short() {
            swb_short(sf_index)
        } else {
            swb_long(sf_index)
        };
        t.ok_or_else(|| Error::Parse("unsupported AAC sampling index".into()))
    }
}

fn parse_ics(br: &mut BitReader) -> CvtResult<Ics> {
    let _ics_reserved = br.bit()?;
    let window_sequence = br.bits(2)? as u8;
    let window_shape = br.bit()? as u8;
    if window_sequence == 2 {
        let max_sfb = br.bits(4)? as usize;
        let grouping = br.bits(7)?;
        let mut groups = Vec::new();
        let mut cur = 1usize;
        for i in 0..7 {
            let b = (grouping >> (6 - i)) & 1;
            if b == 1 {
                cur += 1;
            } else {
                groups.push(cur);
                cur = 1;
            }
        }
        groups.push(cur);
        let num_window_groups = groups.len();
        Ok(Ics {
            window_sequence,
            window_shape,
            max_sfb,
            num_windows: 8,
            num_window_groups,
            window_group_length: groups,
        })
    } else {
        let max_sfb = br.bits(6)? as usize;
        if br.bit()? != 0 {
            return Err(Error::Parse("AAC predictor present (not LC)".into()));
        }
        Ok(Ics {
            window_sequence,
            window_shape,
            max_sfb,
            num_windows: 1,
            num_window_groups: 1,
            window_group_length: vec![1],
        })
    }
}

#[derive(Clone)]
struct TnsFilter {
    length: usize,
    order: usize,
    direction: u32,
    coefs: Vec<f64>,
}

struct Channel {
    ics: Ics,
    /// Scalefactor-band offsets for this channel's window sequence.
    swb_table: &'static [u16],
    band_type: Vec<Vec<u8>>,
    /// Dequantization gains per (group, sfb) — regular and noise bands.
    sf: Vec<f64>,
    /// 0 = regular, 1 = noise (PNS), 2 = intensity position.
    sf_kind: Vec<u8>,
    /// Raw accumulator values (noise gain / intensity position).
    sf_raw: Vec<i32>,
    coef: Vec<f64>,
    tns: Option<Vec<Vec<TnsFilter>>>,
}

fn book_dim_signed(cb: u8) -> (usize, bool) {
    match cb {
        1 | 2 => (4, true),
        3 | 4 => (4, false),
        5 | 6 => (2, true),
        _ => (2, false),
    }
}

fn symbol_values(cb: u8, idx: u16) -> Vec<i64> {
    let idx = idx as i64;
    match cb {
        1 | 2 => vec![
            (idx / 27) % 3 - 1,
            (idx / 9) % 3 - 1,
            (idx / 3) % 3 - 1,
            idx % 3 - 1,
        ],
        3 | 4 => vec![(idx / 27) % 3, (idx / 9) % 3, (idx / 3) % 3, idx % 3],
        5 | 6 => vec![idx / 9 - 4, idx % 9 - 4],
        7 | 8 => vec![idx / 8, idx % 8],
        9 | 10 => vec![idx / 13, idx % 13],
        _ => vec![idx / 17, idx % 17],
    }
}

impl Channel {
    fn parse(
        br: &mut BitReader,
        sf_index: usize,
        shared_ics: Option<Ics>,
        lfe: bool,
        rng: &mut u32,
    ) -> CvtResult<Channel> {
        let global_gain = br.bits(8)? as i32;
        let ics = if lfe {
            let swb = swb_long(sf_index)
                .ok_or_else(|| Error::Parse("unsupported AAC sampling index".into()))?;
            Ics {
                window_sequence: 0,
                window_shape: 1,
                max_sfb: swb.len() - 1,
                num_windows: 1,
                num_window_groups: 1,
                window_group_length: vec![1],
            }
        } else if let Some(s) = shared_ics {
            s
        } else {
            parse_ics(br)?
        };
        let swb_table = ics.swb(sf_index)?;
        let mut ch = Channel {
            ics,
            swb_table,
            band_type: Vec::new(),
            sf: Vec::new(),
            sf_kind: Vec::new(),
            sf_raw: Vec::new(),
            coef: vec![0.0; 1024],
            tns: None,
        };
        ch.parse_section(br)?;
        ch.parse_scalefactors(br, global_gain)?;
        let mut pulse: Option<(usize, Vec<(usize, i64)>)> = None;
        if !lfe {
            if br.bit()? == 1 {
                pulse = Some(parse_pulse(br)?);
            }
            if br.bit()? == 1 {
                ch.tns = Some(parse_tns(br, &ch.ics)?);
            }
            if br.bit()? != 0 {
                return Err(Error::Parse("AAC gain control present (not LC)".into()));
            }
        }
        let mut q = ch.decode_spectral(br)?;
        if let Some((start_sfb, offsets)) = pulse {
            let swb = ch.ics.swb(sf_index)?;
            if start_sfb < swb.len() {
                let mut kk = swb[start_sfb] as usize;
                for (off, amp) in offsets {
                    kk += off;
                    if kk < 1024 {
                        if q[kk] >= 0 {
                            q[kk] += amp;
                        } else {
                            q[kk] -= amp;
                        }
                    }
                }
            }
        }
        ch.dequant(&q, rng);
        Ok(ch)
    }

    fn parse_section(&mut self, br: &mut BitReader) -> CvtResult<()> {
        let short = self.ics.is_short();
        let sect_len_bits: usize = if short { 3 } else { 5 };
        let esc: u32 = (1 << sect_len_bits) - 1;
        let mut band_type = Vec::new();
        for _g in 0..self.ics.num_window_groups {
            let mut bt_g = vec![0u8; self.ics.max_sfb];
            let mut k = 0usize;
            while k < self.ics.max_sfb {
                let cb = br.bits(4)? as u8;
                let mut len = 0usize;
                loop {
                    let inc = br.bits(sect_len_bits)?;
                    len += inc as usize;
                    if inc != esc {
                        break;
                    }
                }
                if len == 0 {
                    return Err(Error::Parse("zero-length AAC section".into()));
                }
                let end = (k + len).min(self.ics.max_sfb);
                for sfb in k..end {
                    bt_g[sfb] = cb;
                }
                k += len;
            }
            band_type.push(bt_g);
        }
        self.band_type = band_type;
        Ok(())
    }

    fn parse_scalefactors(&mut self, br: &mut BitReader, global_gain: i32) -> CvtResult<()> {
        let n = self.ics.num_window_groups * self.ics.max_sfb;
        let mut sf = vec![0.0f64; n];
        let mut sf_kind = vec![0u8; n];
        let mut sf_raw = vec![0i32; n];
        let mut off_sf = global_gain;
        let mut off_noise = global_gain - 90;
        let mut off_is = 0i32;
        let mut noise_first = true;
        let mut idx = 0usize;
        for g in 0..self.ics.num_window_groups {
            for i in 0..self.ics.max_sfb {
                let bt = self.band_type[g][i];
                if bt != 0 {
                    if bt == 14 || bt == 15 {
                        off_is += br.huff(SF_BOOK_INDEX)? as i32 - 60;
                        sf_kind[idx] = 2;
                        sf_raw[idx] = off_is;
                    } else if bt == 13 {
                        if noise_first {
                            off_noise += br.bits(9)? as i32 - 256;
                            noise_first = false;
                        } else {
                            off_noise += br.huff(SF_BOOK_INDEX)? as i32 - 60;
                        }
                        sf_kind[idx] = 1;
                        sf_raw[idx] = off_noise;
                        sf[idx] = 2f64.powf(0.25 * (off_noise - 100) as f64);
                    } else {
                        off_sf += br.huff(SF_BOOK_INDEX)? as i32 - 60;
                        sf_kind[idx] = 0;
                        sf_raw[idx] = off_sf;
                        sf[idx] = 2f64.powf(0.25 * (off_sf - 100) as f64);
                    }
                }
                idx += 1;
            }
        }
        self.sf = sf;
        self.sf_kind = sf_kind;
        self.sf_raw = sf_raw;
        Ok(())
    }

    fn decode_spectral(&self, br: &mut BitReader) -> CvtResult<Vec<i64>> {
        let ics = &self.ics;
        let mut q = vec![0i64; 1024];
        let short = ics.is_short();
        let c: usize = if short { 128 } else { 1024 };
        let swb = self.swb_table;
        for g in 0..ics.num_window_groups {
            let win0: usize = ics.window_group_length[..g].iter().sum();
            for sfb in 0..ics.max_sfb {
                let bt = self.band_type[g][sfb];
                if bt == 0 || bt == 13 || bt == 14 || bt == 15 {
                    continue;
                }
                if bt > 11 {
                    return Err(Error::Parse("reserved AAC codebook".into()));
                }
                let (dim, signed) = book_dim_signed(bt);
                for w in 0..ics.window_group_length[g] {
                    let win_base = (win0 + w) * c;
                    let start = swb[sfb] as usize;
                    let end = swb[sfb + 1] as usize;
                    let mut k = start;
                    while k < end {
                        let sym = br.huff((bt - 1) as usize)?;
                        let mut vals = symbol_values(bt, sym);
                        if bt == 11 {
                            // Book 11 ordering (validated against
                            // FFmpeg): sign bits for both nonzero
                            // components first (16 counts as nonzero),
                            // then the escape sequences in order.
                            let mut signs = [false; 2];
                            for j in 0..2 {
                                if vals[j] != 0 {
                                    signs[j] = br.bit()? == 1;
                                }
                            }
                            for j in 0..2 {
                                if vals[j] == 16 {
                                    let mut nn: u32 = 0;
                                    while br.bit()? == 1 {
                                        nn += 1;
                                        if nn > 30 {
                                            return Err(Error::Parse(
                                                "AAC escape sequence too long".into(),
                                            ));
                                        }
                                    }
                                    vals[j] = (1i64 << (nn + 4)) + br.bits((nn + 4) as usize)? as i64;
                                }
                                if signs[j] {
                                    vals[j] = -vals[j];
                                }
                            }
                        } else {
                            for j in 0..vals.len() {
                                if !signed && vals[j] != 0 && br.bit()? == 1 {
                                    vals[j] = -vals[j];
                                }
                            }
                        }
                        for (j, val) in vals.iter().enumerate() {
                            if k + j < end {
                                q[win_base + k + j] = *val;
                            }
                        }
                        k += dim;
                    }
                }
            }
        }
        Ok(q)
    }

    fn dequant(&mut self, q: &[i64], rng: &mut u32) {
        let ics = &self.ics;
        let swb = self.swb_table;
        let short = ics.is_short();
        let c: usize = if short { 128 } else { 1024 };
        let mut idx = 0usize;
        for g in 0..ics.num_window_groups {
            let win0: usize = ics.window_group_length[..g].iter().sum();
            for sfb in 0..ics.max_sfb {
                let bt = self.band_type[g][sfb];
                if bt != 0 {
                    let gain = self.sf[idx];
                    if self.sf_kind[idx] == 1 {
                        // PNS: pseudo-random values normalized so the
                        // band energy equals gain^2 per window.
                        for w in 0..ics.window_group_length[g] {
                            let win_base = (win0 + w) * c;
                            let start = swb[sfb] as usize;
                            let end = swb[sfb + 1] as usize;
                            let mut rs: Vec<f64> = Vec::with_capacity(end - start);
                            let mut energy = 0.0f64;
                            for _ in start..end {
                                let r = lcg(rng) as f64;
                                energy += r * r;
                                rs.push(r);
                            }
                            let denom = energy.sqrt();
                            if denom > 0.0 {
                                for (j, r) in rs.iter().enumerate() {
                                    self.coef[win_base + start + j] = r * gain / denom;
                                }
                            }
                        }
                    } else {
                        for w in 0..ics.window_group_length[g] {
                            let win_base = (win0 + w) * c;
                            for k in (swb[sfb] as usize)..(swb[sfb + 1] as usize) {
                                let v = q[win_base + k];
                                if v != 0 {
                                    let mag = (v.unsigned_abs() as f64).powf(4.0 / 3.0);
                                    self.coef[win_base + k] =
                                        if v < 0 { -mag * gain } else { mag * gain };
                                }
                            }
                        }
                    }
                }
                idx += 1;
            }
        }
    }
}

fn lcg(state: &mut u32) -> i32 {
    *state = state.wrapping_mul(1664525).wrapping_add(1013904223);
    *state as i32
}

fn parse_pulse(br: &mut BitReader) -> CvtResult<(usize, Vec<(usize, i64)>)> {
    let n = br.bits(2)? as usize + 1;
    let start = br.bits(5)? as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push((br.bits(5)? as usize, br.bits(4)? as i64));
    }
    Ok((start, out))
}

fn parse_tns(br: &mut BitReader, ics: &Ics) -> CvtResult<Vec<Vec<TnsFilter>>> {
    let short = ics.is_short();
    let mut filters = Vec::new();
    for _w in 0..ics.num_windows {
        let nf = br.bits(if short { 1 } else { 2 })? as usize;
        let mut fl = Vec::new();
        if nf > 0 {
            let res = br.bit()?;
            for _ in 0..nf {
                let length = br.bits(if short { 4 } else { 6 })? as usize;
                let order = br.bits(if short { 3 } else { 5 })? as usize;
                let mut direction = 0u32;
                let mut coefs = Vec::new();
                if order > 0 {
                    direction = br.bit()?;
                    let compress = br.bit()?;
                    let nbits = (res + 3 - compress) as usize;
                    let map_index = (compress * 2 + res) as usize;
                    for _ in 0..order {
                        let ci = br.bits(nbits)? as usize;
                        coefs.push(TNS_TMP2_MAP[map_index][ci] as f64);
                    }
                }
                fl.push(TnsFilter {
                    length,
                    order,
                    direction,
                    coefs,
                });
            }
        }
        filters.push(fl);
    }
    Ok(filters)
}

fn apply_tns(coef: &mut [f64], ics: &Ics, filters: &[Vec<TnsFilter>], sf_index: usize) {
    let short = ics.is_short();
    for w in 0..ics.num_windows {
        if w >= filters.len() {
            break;
        }
        for f in &filters[w] {
            if f.order == 0 {
                continue;
            }
            // Reflection coefficients -> LPC via the step-up recursion.
            let mut a = vec![0.0f64; f.order + 1];
            a[0] = 1.0;
            for m in 0..f.order {
                let kk = f.coefs[m];
                let prev = a.clone();
                for j in 1..=(m + 1) {
                    a[j] = prev[j] + kk * prev[m + 1 - j];
                }
            }
            let lpc = &a[1..];
            let (start, end, base) = if short {
                let swb = match swb_short(sf_index) {
                    Some(s) => s,
                    None => return,
                };
                let idx = (swb.len() - 1).saturating_sub(f.length);
                (swb[idx] as usize, 128usize, w * 128)
            } else {
                let swb = match swb_long(sf_index) {
                    Some(s) => s,
                    None => return,
                };
                let idx = (swb.len() - 1).saturating_sub(f.length);
                (swb[idx] as usize, 1024usize, 0usize)
            };
            let mut state = vec![0.0f64; f.order];
            if f.direction == 0 {
                for i in start..end {
                    let mut acc = coef[base + i];
                    for j in 0..f.order {
                        acc -= lpc[j] * state[j];
                    }
                    state.insert(0, acc);
                    state.truncate(f.order);
                    coef[base + i] = acc;
                }
            } else {
                for i in (start..end).rev() {
                    let mut acc = coef[base + i];
                    for j in 0..f.order {
                        acc -= lpc[j] * state[j];
                    }
                    state.insert(0, acc);
                    state.truncate(f.order);
                    coef[base + i] = acc;
                }
            }
        }
    }
}

// ---------- windows and IMDCT filterbank ----------

fn bessel_i0(x: f64) -> f64 {
    let y = x * x / 4.0;
    let mut t = 1.0f64;
    let mut s = 1.0f64;
    let mut k = 1.0f64;
    while t.abs() > 1e-13 {
        t *= y / (k * k);
        s += t;
        k += 1.0;
    }
    s
}

/// Rising Kaiser–Bessel-derived half window of length `n`, built the
/// way FFmpeg's `ff_kbd_window_init` builds it (integer grid, square
/// root of the normalized cumulative Kaiser window). The result is
/// Princen–Bradley exact: `w[i]^2 + w_rev[i]^2` complements correctly
/// in the overlap-add.
fn kbd_half(n: usize, alpha: f64) -> Vec<f64> {
    let alpha2 = 4.0 * (alpha * std::f64::consts::PI / n as f64).powi(2);
    let half = n / 2;
    let mut temp = vec![0.0f64; half + 1];
    for i in 0..=half {
        temp[i] = bessel_i0(((i * (n - i)) as f64 * alpha2).sqrt());
    }
    let mut scale = 0.0f64;
    for i in 0..=half {
        scale += temp[i] * (1.0 + if i != 0 && i < half { 1.0 } else { 0.0 });
    }
    let scale = 1.0 / (scale + 1.0);
    let mut out = vec![0.0f64; n];
    let mut s = 0.0f64;
    for i in 0..=half {
        s += temp[i];
        out[i] = (s * scale).sqrt();
    }
    for i in (half + 1)..n {
        s += temp[n - i];
        out[i] = (s * scale).sqrt();
    }
    out
}

/// One half (length `n`) of a block window: `right == false` is the
/// rising (left) half, `right == true` the falling (right) half.
/// Shape 1 = sine, shape 0 = KBD.
fn half_window(n: usize, shape: u8, right: bool) -> Vec<f64> {
    if shape == 1 {
        let mut v = Vec::with_capacity(n);
        for i in 0..n {
            let a = std::f64::consts::PI / (2.0 * n as f64) * (i as f64 + 0.5);
            v.push(if right { a.cos() } else { a.sin() });
        }
        v
    } else {
        let k = kbd_half(n, if n == 1024 { 4.0 } else { 6.0 });
        if right {
            k.iter().rev().copied().collect()
        } else {
            k
        }
    }
}

/// cos(2*pi*j/8192) table, shared by both IMDCT sizes: every IMDCT
/// angle is an exact multiple of 2*pi/8192.
fn cos_table() -> &'static Vec<f64> {
    static TABLE: OnceLock<Vec<f64>> = OnceLock::new();
    TABLE.get_or_init(|| {
        (0..8192)
            .map(|j| (2.0 * std::f64::consts::PI * j as f64 / 8192.0).cos())
            .collect()
    })
}

/// IMDCT of one block: `coef` has n/2 entries, output has n entries,
/// scaled by 2/n (so the result is in PCM `i16` units once windowed
/// and overlap-added with the dequantization gains used here).
fn imdct(coef: &[f64], n: usize, out: &mut [f64]) {
    let table = cos_table();
    let half = n / 2;
    for nn in 0..n {
        // angle = (2*pi/n) * (nn + 0.5 + n/4) * (k + 0.5)
        //       = 2*pi * A*B / (4n), A = 2*nn + 1 + n/2, B = 2*k + 1.
        let a: u64 = (2 * nn + 1 + n / 2) as u64;
        let mut acc = 0.0f64;
        for k in 0..half {
            let b: u64 = (2 * k + 1) as u64;
            let idx = ((a * b * (8192 / (4 * n)) as u64) % 8192) as usize;
            acc += coef[k] * table[idx];
        }
        out[nn] = acc * (2.0 / n as f64);
    }
}

/// The windowed IMDCT block (2048 samples before overlap-add).
fn imdct_block(coef: &[f64], seq: u8, prev_shape: u8, shape: u8) -> Vec<f64> {
    let mut out = vec![0.0f64; 2048];
    if seq != 2 {
        let mut x = vec![0.0f64; 2048];
        imdct(&coef[..1024], 2048, &mut x);
        let mut w = vec![0.0f64; 2048];
        match seq {
            0 => {
                w[..1024].copy_from_slice(&half_window(1024, prev_shape, false));
                w[1024..].copy_from_slice(&half_window(1024, shape, true));
            }
            1 => {
                w[..1024].copy_from_slice(&half_window(1024, prev_shape, false));
                for v in w[1024..1472].iter_mut() {
                    *v = 1.0;
                }
                w[1472..1600].copy_from_slice(&half_window(128, shape, true));
            }
            _ => {
                // LONG_STOP (3) and any reserved value: stop shape.
                w[448..576].copy_from_slice(&half_window(128, prev_shape, false));
                for v in w[576..1024].iter_mut() {
                    *v = 1.0;
                }
                w[1024..].copy_from_slice(&half_window(1024, shape, true));
            }
        }
        for i in 0..2048 {
            out[i] = x[i] * w[i];
        }
    } else {
        let mut x = vec![0.0f64; 256];
        for i in 0..8 {
            imdct(&coef[i * 128..(i + 1) * 128], 256, &mut x);
            let left_shape = if i == 0 { prev_shape } else { shape };
            let mut w = Vec::with_capacity(256);
            w.extend_from_slice(&half_window(128, left_shape, false));
            w.extend_from_slice(&half_window(128, shape, true));
            let base = 448 + 128 * i;
            for j in 0..256 {
                out[base + j] += x[j] * w[j];
            }
        }
    }
    out
}

struct Filterbank {
    overlap: Vec<f64>,
    prev_shape: u8,
}

impl Filterbank {
    fn new() -> Self {
        Filterbank {
            overlap: vec![0.0; 1024],
            prev_shape: 1,
        }
    }

    fn run(&mut self, coef: &[f64], ics: &Ics) -> Vec<f64> {
        let tmp = imdct_block(coef, ics.window_sequence, self.prev_shape, ics.window_shape);
        let mut out = vec![0.0f64; 1024];
        for i in 0..1024 {
            out[i] = self.overlap[i] + tmp[i];
        }
        self.overlap.copy_from_slice(&tmp[1024..]);
        self.prev_shape = ics.window_shape;
        out
    }
}

// ---------- raw_data_block decoding ----------

fn skip_pce(br: &mut BitReader) -> CvtResult<()> {
    // element_instance_tag (4) already consumed by the caller.
    let _profile = br.bits(2)?;
    let _sf_index = br.bits(4)?;
    let num_front = br.bits(4)?;
    for _ in 0..num_front {
        let _is_cpe = br.bit()?;
        let _tag = br.bits(4)?;
    }
    let num_side = br.bits(4)?;
    for _ in 0..num_side {
        let _is_cpe = br.bit()?;
        let _tag = br.bits(4)?;
    }
    let num_back = br.bits(4)?;
    for _ in 0..num_back {
        let _is_cpe = br.bit()?;
        let _tag = br.bits(4)?;
    }
    let num_lfe = br.bits(4)?;
    for _ in 0..num_lfe {
        let _tag = br.bits(4)?;
    }
    let num_assoc = br.bits(3)?;
    for _ in 0..num_assoc {
        let _tag = br.bits(4)?;
    }
    let num_cc = br.bits(4)?;
    for _ in 0..num_cc {
        let _is_ind_sw = br.bit()?;
        let _tag = br.bits(4)?;
    }
    if br.bit()? == 1 {
        let _mono_mixdown_number = br.bits(4)?;
    }
    if br.bit()? == 1 {
        let _stereo_mixdown_number = br.bits(4)?;
    }
    if br.bit()? == 1 {
        let _matrix_number = br.bits(2)?;
        let _pseudo_surround = br.bit()?;
    }
    let comment_bytes = br.bits(8)? as usize;
    br.skip(comment_bytes * 8)?;
    Ok(())
}

/// Decode one raw_data_block into per-channel spectral data (TNS not
/// yet applied, filterbank not yet run).
fn decode_block(
    payload: &[u8],
    sf_index: usize,
    rng: &mut u32,
) -> CvtResult<Vec<Channel>> {
    let mut br = BitReader::new(payload);
    let mut chans: Vec<Channel> = Vec::new();
    let total_bits = payload.len() * 8;
    for _ in 0..16 {
        if br.pos >= total_bits {
            break;
        }
        let eid = br.bits(3)?;
        if eid == 7 {
            break;
        }
        if eid != 6 {
            let _tag = br.bits(4)?;
        }
        match eid {
            0 => {
                chans.push(Channel::parse(&mut br, sf_index, None, false, rng)?);
            }
            3 => {
                chans.push(Channel::parse(&mut br, sf_index, None, true, rng)?);
            }
            1 => {
                let common = br.bit()? == 1;
                if common {
                    let ics = parse_ics(&mut br)?;
                    let ms_present = br.bits(2)?;
                    let mut ms_used: Vec<bool> = Vec::new();
                    if ms_present == 1 {
                        for _g in 0..ics.num_window_groups {
                            for _s in 0..ics.max_sfb {
                                ms_used.push(br.bit()? == 1);
                            }
                        }
                    }
                    let mut left =
                        Channel::parse(&mut br, sf_index, Some(ics.clone()), false, rng)?;
                    let mut right =
                        Channel::parse(&mut br, sf_index, Some(ics), false, rng)?;
                    apply_joint_stereo(&mut left, &mut right, ms_present, &ms_used);
                    chans.push(left);
                    chans.push(right);
                } else {
                    chans.push(Channel::parse(&mut br, sf_index, None, false, rng)?);
                    chans.push(Channel::parse(&mut br, sf_index, None, false, rng)?);
                }
            }
            4 => {
                // Data Stream Element: skip byte-aligned payload.
                let align = br.bit()? == 1;
                let mut count = br.bits(8)? as usize;
                if count == 255 {
                    count += br.bits(8)? as usize;
                }
                if align {
                    let skip = (8 - (br.pos % 8)) % 8;
                    br.skip(skip)?;
                }
                br.skip(count * 8)?;
            }
            6 => {
                // Fill element: the count includes the 4-bit
                // extension type, which the count*8 skip covers.
                let mut count = br.bits(4)? as i64;
                if count == 15 {
                    count += br.bits(8)? as i64 - 1;
                }
                if count < 0 {
                    return Err(Error::Parse("bad AAC fill count".into()));
                }
                br.skip(count as usize * 8)?;
            }
            5 => {
                skip_pce(&mut br)?;
            }
            2 => {
                return Err(Error::Parse("AAC coupling channel unsupported".into()));
            }
            _ => {
                return Err(Error::Parse("reserved AAC element id".into()));
            }
        }
    }
    Ok(chans)
}

/// MS / intensity joint stereo for a common-window CPE, applied to
/// the dequantized coefficients of both channels (before TNS).
fn apply_joint_stereo(left: &mut Channel, right: &mut Channel, ms_present: u32, ms_used: &[bool]) {
    let ics = left.ics.clone();
    let short = ics.is_short();
    let c: usize = if short { 128 } else { 1024 };
    let swb = left.swb_table;
    let mut idx = 0usize;
    for g in 0..ics.num_window_groups {
        let win0: usize = ics.window_group_length[..g].iter().sum();
        for sfb in 0..ics.max_sfb {
            let bt_r = right.band_type[g][sfb];
            let ms = if ms_present == 1 {
                ms_used.get(idx).copied().unwrap_or(false)
            } else {
                ms_present == 2
            };
            for w in 0..ics.window_group_length[g] {
                let wb = (win0 + w) * c;
                let s0 = swb[sfb] as usize;
                let s1 = swb[sfb + 1] as usize;
                if bt_r == 14 || bt_r == 15 {
                    let scale = 2f64.powf(-0.25 * right.sf_raw[idx] as f64);
                    let sign = if (bt_r == 15 && ms) || (bt_r == 14 && !ms) {
                        -1.0
                    } else {
                        1.0
                    };
                    for k in s0..s1 {
                        right.coef[wb + k] = left.coef[wb + k] * scale * sign;
                    }
                } else if ms && bt_r != 0 && right.sf_kind[idx] != 1 {
                    for k in s0..s1 {
                        let m = left.coef[wb + k];
                        let s = right.coef[wb + k];
                        left.coef[wb + k] = m + s;
                        right.coef[wb + k] = m - s;
                    }
                }
            }
            idx += 1;
        }
    }
}

/// Shared decode state: filterbanks per output channel plus the PNS
/// random-generator state (which runs continuously across frames).
struct DecodeState {
    filt: Vec<Filterbank>,
    rng: u32,
}

impl DecodeState {
    fn new() -> Self {
        DecodeState {
            filt: Vec::new(),
            rng: 0x1f2e_3d4c,
        }
    }

    /// Decode one raw_data_block and produce interleaved PCM for
    /// `out_channels` channels (duplicating a lone channel when a
    /// stereo output was requested from a mono element, matching the
    /// original library's mono forcing).
    fn frame_pcm(
        &mut self,
        payload: &[u8],
        sf_index: usize,
        out_channels: usize,
    ) -> CvtResult<Vec<i16>> {
        let mut chans = decode_block(payload, sf_index, &mut self.rng)?;
        if chans.is_empty() {
            return Err(Error::Parse("AAC frame with no channel elements".into()));
        }
        while self.filt.len() < chans.len() {
            self.filt.push(Filterbank::new());
        }
        let mut per_channel: Vec<Vec<i16>> = Vec::new();
        for (i, ch) in chans.iter_mut().enumerate() {
            if let Some(tns) = ch.tns.take() {
                apply_tns(&mut ch.coef, &ch.ics, &tns, sf_index);
            }
            let floats = self.filt[i].run(&ch.coef, &ch.ics);
            per_channel.push(
                floats
                    .iter()
                    .map(|&v| v.round().clamp(-32768.0, 32767.0) as i16)
                    .collect(),
            );
        }
        let have = per_channel.len();
        let mut pcm = Vec::with_capacity(1024 * out_channels);
        for n in 0..1024 {
            for oc in 0..out_channels {
                let src = if oc < have { oc } else { have - 1 };
                pcm.push(per_channel[src][n]);
            }
        }
        Ok(pcm)
    }
}

// ---------- public API ----------

/// AAC-LC decoder implementing the pipeline's [`AacDecoder`] trait:
/// configured from the track AudioSpecificConfig, then fed one raw
/// (ADTS-less) MP4 sample per `decode_frame` call.
pub struct LcAacDecoder {
    sf_index: usize,
    channels: u16,
    state: DecodeState,
}

impl LcAacDecoder {
    pub fn new() -> Self {
        LcAacDecoder {
            sf_index: 0,
            channels: 0,
            state: DecodeState::new(),
        }
    }
}

impl Default for LcAacDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AacDecoder for LcAacDecoder {
    fn configure(&mut self, asc: &[u8], _sample_rate: u32, channels: u16) -> CvtResult<()> {
        if asc.len() < 2 {
            return Err(Error::Parse("AudioSpecificConfig too short".into()));
        }
        let aot = asc[0] >> 3;
        if aot != 2 {
            return Err(Error::UnsupportedCodec(format!(
                "AAC object type {aot} (only AAC-LC is decoded)"
            )));
        }
        let sf_index = (((asc[0] & 0x07) as usize) << 1) | ((asc[1] >> 7) as usize);
        if sf_index >= RATES.len() {
            return Err(Error::UnsupportedCodec(
                "AAC explicit sample rate (no scalefactor-band table)".into(),
            ));
        }
        if swb_long(sf_index).is_none() {
            return Err(Error::UnsupportedCodec(format!(
                "AAC sampling index {sf_index} unsupported"
            )));
        }
        if channels != 1 && channels != 2 {
            return Err(Error::UnsupportedCodec(format!(
                "AAC channel configuration for {channels} channels unsupported"
            )));
        }
        self.sf_index = sf_index;
        self.channels = channels;
        self.state = DecodeState::new();
        Ok(())
    }

    fn decode_frame(&mut self, frame: &[u8]) -> CvtResult<Vec<i16>> {
        if self.channels == 0 {
            return Err(Error::Parse("AAC decoder used before configure".into()));
        }
        self.state
            .frame_pcm(frame, self.sf_index, self.channels as usize)
    }
}

/// Decode a complete ADTS AAC-LC stream to interleaved PCM.
/// Returns `(pcm, sample_rate, channels)`.
pub fn decode_adts_stream(data: &[u8]) -> CvtResult<(Vec<i16>, u32, u16)> {
    let mut state = DecodeState::new();
    let mut pcm: Vec<i16> = Vec::new();
    let mut rate = 0u32;
    let mut out_channels = 0usize;
    let mut sf_index = 0usize;
    let mut pos = 0usize;
    while pos + 7 <= data.len() {
        if data[pos] != 0xff || (data[pos + 1] & 0xf0) != 0xf0 {
            return Err(Error::Parse("ADTS sync word not found".into()));
        }
        let protection_absent = data[pos + 1] & 1;
        let sfi = ((data[pos + 2] >> 2) & 0x0f) as usize;
        let frame_length = (((data[pos + 3] & 0x03) as usize) << 11)
            | ((data[pos + 4] as usize) << 3)
            | (((data[pos + 5] >> 5) & 0x07) as usize);
        let header = if protection_absent == 1 { 7 } else { 9 };
        if frame_length < header || pos + frame_length > data.len() {
            return Err(Error::Parse("truncated ADTS frame".into()));
        }
        if sfi >= RATES.len() {
            return Err(Error::UnsupportedCodec(
                "ADTS explicit sample rate unsupported".into(),
            ));
        }
        if rate == 0 {
            rate = RATES[sfi];
            sf_index = sfi;
        }
        let payload = &data[pos + header..pos + frame_length];
        if out_channels == 0 {
            // Peek at the first frame to learn the channel count from
            // the decoded elements (1 for SCE, 2 for CPE).
            let mut probe_rng = state.rng;
            let chans = decode_block(payload, sf_index, &mut probe_rng)?;
            out_channels = chans.len().min(2);
            if out_channels == 0 {
                return Err(Error::Parse("ADTS frame with no channel elements".into()));
            }
        }
        let frame = state.frame_pcm(payload, sf_index, out_channels)?;
        pcm.extend_from_slice(&frame);
        pos += frame_length;
    }
    if rate == 0 {
        return Err(Error::Parse("no ADTS frames found".into()));
    }
    Ok((pcm, rate, out_channels as u16))
}

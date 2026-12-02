//! MPEG-1 Layer III encoder from interleaved `i16` PCM, in pure Rust.
//!
//! A Shine-style, psychoacoustic-free encoder: 32-band polyphase
//! analysis filterbank, long-block MDCT with alias reduction, a simple
//! peak-based quantizer using scalefactor bands and the standard
//! Huffman tables (maximum quantized magnitude 7, so no ESC/linbits
//! tables are needed), and fixed-size frames with `main_data_begin`
//! always 0 (no bit reservoir). All blocks are long blocks; there is
//! no block switching and no joint stereo.
//!
//! The analysis prototype filter is a designed 512-tap
//! Kaiser-windowed sinc (cutoff at the subband crossover, fs/128);
//! measured against FFmpeg's decoder it performs on par with the
//! standard MPEG prototype window for this encoder's purposes
//! (see the crate README for validation numbers).
//!
//! Only MPEG-1 sample rates (44100 / 48000 / 32000 Hz) are encoded
//! natively. Other input rates are resampled to 44100 Hz by linear
//! interpolation inside the encoder. The requested bitrate is mapped
//! to the smallest standard MPEG-1 Layer III bitrate that is not
//! below it (minimum 32 kbps), because the frame header can only
//! carry standard bitrates.

use crate::convert::Mp3Encoder;
use crate::error::{CvtResult, Error};
use crate::mp3_tables::{PairTable, BITRATES, GRANULE_SIZE, PAIR_TABLES, SFB_LONG, SLEN1_TAB, SLEN2_TAB};

/// Divisor mapping this encoder's raw MDCT coefficients onto the
/// dequantizer scale of a standard decoder (measured against
/// FFmpeg's synthesis chain gain; the negative sign absorbs the
/// analysis chain's net polarity).
const COEF_DIVISOR: f64 = -149_000.0;
/// Quantizer reference: 7^(4/3), the dequantized value of the largest
/// quantized magnitude this encoder emits.
const QMAX_DEQ: f64 = 13.39;
/// Scalefactor bits per granule with scalefac_compress = 15
/// (slen1 = 4, slen2 = 3): 11*4 + 10*3.
const PART2_BITS: usize = 74;
/// scalefac_compress used for every granule.
const SF_COMPRESS: usize = 15;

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

/// The 512-tap analysis prototype: sinc((n-255.5)/64)/64 windowed by a
/// Kaiser window with beta = 6 (the same construction numpy's
/// `sinc`/`kaiser` produced for the validated prototype).
fn make_prototype() -> Vec<f64> {
    let mut out = Vec::with_capacity(512);
    let denom = bessel_i0(6.0);
    for n in 0..512 {
        let x = (n as f64 - 255.5) / 64.0;
        let sinc = (std::f64::consts::PI * x).sin() / (std::f64::consts::PI * x);
        let r = (n as f64 - 255.5) / 255.5;
        let kaiser = bessel_i0(6.0 * (1.0 - r * r).max(0.0).sqrt()) / denom;
        out.push(sinc / 64.0 * kaiser);
    }
    out
}

const ALIAS_C: [f64; 8] = [-0.6, -0.535, -0.33, -0.185, -0.095, -0.041, -0.0142, -0.0037];

fn alias_cs_ca() -> ([f64; 8], [f64; 8]) {
    let mut cs = [0.0; 8];
    let mut ca = [0.0; 8];
    for i in 0..8 {
        cs[i] = 1.0 / (1.0 + ALIAS_C[i] * ALIAS_C[i]).sqrt();
        ca[i] = ALIAS_C[i] * cs[i];
    }
    (cs, ca)
}

struct BitWriter {
    bytes: Vec<u8>,
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            bytes: Vec::new(),
            acc: 0,
            nbits: 0,
        }
    }

    fn put(&mut self, value: u32, n: u32) {
        if n == 0 {
            return;
        }
        self.acc = (self.acc << n) | (value & ((1u32 << n) - 1)) as u64;
        self.nbits += n;
        while self.nbits >= 8 {
            self.nbits -= 8;
            self.bytes.push((self.acc >> self.nbits) as u8);
        }
        self.acc &= (1u64 << self.nbits) - 1;
    }

    fn pad_to_byte(&mut self) {
        if self.nbits > 0 {
            let pad = 8 - self.nbits;
            self.put(0, pad);
        }
    }
}

struct GranuleData {
    q: Vec<i32>,
    qs: Vec<u32>,
    sf: Vec<i32>,
    part3_bits: usize,
    big_values: usize,
    quads: usize,
    tables: [usize; 3],
}

/// MP3 encoder implementing the pipeline's [`Mp3Encoder`] trait.
pub struct ShineMp3Encoder {
    configured: bool,
    in_rate: u32,
    out_rate: u32,
    sr_index: usize,
    channels: usize,
    br_index: u32,
    bitrate: u32,
    sfb: [u16; 22],
    proto: Vec<f64>,
    mcos: [[f64; 64]; 32],
    alias_cs: [f64; 8],
    alias_ca: [f64; 8],
    hist: Vec<Vec<f64>>,
    prev_sb: Vec<[[f64; 18]; 32]>,
    pad_acc: u32,
    pending_in: Vec<i16>,
    resamp_pos: f64,
    pending_out: Vec<i16>,
}

impl ShineMp3Encoder {
    pub fn new() -> Self {
        let (cs, ca) = alias_cs_ca();
        let mut mcos = [[0.0f64; 64]; 32];
        for k in 0..32 {
            for i in 0..64 {
                mcos[k][i] = ((2 * k + 1) as f64 * (i + 16) as f64 * std::f64::consts::PI / 64.0).cos();
            }
        }
        ShineMp3Encoder {
            configured: false,
            in_rate: 0,
            out_rate: 44100,
            sr_index: 0,
            channels: 2,
            br_index: 9,
            bitrate: 128,
            sfb: SFB_LONG[0],
            proto: make_prototype(),
            mcos,
            alias_cs: cs,
            alias_ca: ca,
            hist: Vec::new(),
            prev_sb: Vec::new(),
            pad_acc: 0,
            pending_in: Vec::new(),
            resamp_pos: 0.0,
            pending_out: Vec::new(),
        }
    }

    fn sfb_end(&self, band: usize) -> usize {
        if band + 1 < 22 {
            self.sfb[band + 1] as usize
        } else {
            GRANULE_SIZE as usize
        }
    }

    /// PQMF analysis of one granule (576 samples, one channel) into
    /// subband samples [band][time].
    fn pqmf_granule(&mut self, ch: usize, pcm: &[f64]) -> [[f64; 18]; 32] {
        let mut out = [[0.0f64; 18]; 32];
        // Work on a local copy of the history to satisfy the borrow
        // checker while reading the prototype/matrix tables.
        let mut hist = self.hist[ch].clone();
        for blk in 0..18 {
            hist.rotate_left(32);
            hist[480..512].copy_from_slice(&pcm[blk * 32..(blk + 1) * 32]);
            let mut y = [0.0f64; 64];
            for i in 0..64 {
                let mut acc = 0.0f64;
                for j in 0..8 {
                    let v = hist[i + 64 * j] * self.proto[i + 64 * j];
                    if j % 2 == 0 {
                        acc += v;
                    } else {
                        acc -= v;
                    }
                }
                y[i] = acc;
            }
            for band in 0..32 {
                let mut acc = 0.0f64;
                for i in 0..64 {
                    acc += y[i] * self.mcos[band][i];
                }
                out[band][blk] = acc;
            }
        }
        self.hist[ch] = hist;
        // The analysis filter inverts the odd samples of odd subbands
        // (Shine's restore_inverted_samples).
        for k in (1..18).step_by(2) {
            for band in (1..32).step_by(2) {
                out[band][k] = -out[band][k];
            }
        }
        out
    }

    /// Long-block MDCT (with alias reduction) of one granule/channel:
    /// subband samples of the previous and current granule -> 576
    /// coefficients in frequency order, on the decoder's scale.
    fn mdct(&self, prev: &[[f64; 18]; 32], cur: &[[f64; 18]; 32]) -> Vec<f64> {
        let mut coef = vec![0.0f64; 576];
        let mut w = [0.0f64; 36];
        for n in 0..36 {
            w[n] = (std::f64::consts::PI * (n as f64 + 0.5) / 36.0).sin();
        }
        for sb in 0..32 {
            let mut x = [0.0f64; 36];
            x[..18].copy_from_slice(&prev[sb]);
            x[18..].copy_from_slice(&cur[sb]);
            for k in 0..18 {
                let mut acc = 0.0f64;
                for n in 0..36 {
                    acc += x[n] * w[n]
                        * ((2.0 * std::f64::consts::PI / 36.0) * (n as f64 + 9.5) * (k as f64 + 0.5))
                            .cos();
                }
                coef[sb * 18 + k] = acc;
            }
        }
        // Alias reduction (Shine's cmuls direction).
        let mut c2 = coef.clone();
        for band in 1..32 {
            for k in 0..8 {
                let a = c2[band * 18 + k];
                let b = c2[(band - 1) * 18 + (17 - k)];
                c2[band * 18 + k] = a * self.alias_cs[k] + b * self.alias_ca[k];
                c2[(band - 1) * 18 + (17 - k)] = b * self.alias_cs[k] - a * self.alias_ca[k];
            }
        }
        for v in c2.iter_mut() {
            *v /= COEF_DIVISOR;
        }
        c2
    }

    fn quantize(&self, xr: &[f64], gg: i32) -> (Vec<i32>, Vec<u32>, Vec<i32>) {
        let step0 = 2f64.powf((gg - 210) as f64 / 4.0);
        let mut sf = vec![0i32; 21];
        let mut q = vec![0i32; 576];
        let mut qs = vec![0u32; 576];
        for b in 0..21 {
            let lo = self.sfb[b] as usize;
            let hi = self.sfb_end(b);
            let mut m = 0.0f64;
            for &v in &xr[lo..hi] {
                if v.abs() > m {
                    m = v.abs();
                }
            }
            let maxsf: i32 = if b <= 10 { 15 } else { 7 };
            if m > 0.0 {
                let s = (2.0 * (QMAX_DEQ * step0 / m).log2()).round() as i32;
                sf[b] = s.clamp(0, maxsf);
            }
            let gain = step0 * 2f64.powf(-sf[b] as f64 / 2.0);
            for i in lo..hi {
                let mut qq = (xr[i].abs() / gain).powf(0.75).round();
                if qq > 7.0 {
                    qq = 7.0;
                }
                qs[i] = qq as u32;
                q[i] = if xr[i] < 0.0 { -(qq as i32) } else { qq as i32 };
            }
        }
        (q, qs, sf)
    }

    /// Bit accounting for one granule: (part3 bits, big_values,
    /// count1 quads, table_select per region).
    fn granule_bits(&self, qs: &[u32]) -> (usize, usize, usize, [usize; 3]) {
        let mut big_end = 0usize;
        for i in (0..576).rev() {
            if qs[i] > 1 {
                big_end = i + 1;
                break;
            }
        }
        if big_end % 2 == 1 {
            big_end += 1;
        }
        let mut last_nz: Option<usize> = None;
        for i in (0..576).rev() {
            if qs[i] > 0 {
                last_nz = Some(i);
                break;
            }
        }
        let mut c1_end = big_end;
        if let Some(ln) = last_nz {
            if ln >= big_end {
                let need = ln + 1 - big_end;
                c1_end = big_end + 4 * ((need + 3) / 4);
            }
        }
        if c1_end > 576 {
            c1_end = 576;
        }
        let r1 = self.sfb[8] as usize;
        let r2 = self.sfb[14] as usize;
        let bounds = [
            0,
            r1.min(big_end),
            r2.min(big_end),
            big_end,
        ];
        let mut tables = [1usize; 3];
        let mut bits = 0usize;
        for r in 0..3 {
            let (lo, hi) = (bounds[r], bounds[r + 1]);
            if hi <= lo {
                tables[r] = 1;
                continue;
            }
            let mut mx = 0u32;
            for &v in &qs[lo..hi] {
                if v > mx {
                    mx = v;
                }
            }
            let (tsel, table) = PAIR_TABLES
                .iter()
                .find(|e| mx < e.1.ylen as u32)
                .copied()
                .unwrap_or(PAIR_TABLES[PAIR_TABLES.len() - 1]);
            tables[r] = tsel as usize;
            let ylen = table.ylen as usize;
            let mut i = lo;
            while i < hi {
                let idx = qs[i] as usize * ylen + qs[i + 1] as usize;
                bits += table.lens[idx] as usize
                    + if qs[i] > 0 { 1 } else { 0 }
                    + if qs[i + 1] > 0 { 1 } else { 0 };
                i += 2;
            }
        }
        let quads = (c1_end - big_end) / 4;
        let mut i = big_end;
        while i < c1_end {
            let p = qs[i] as usize
                + ((qs[i + 1] as usize) << 1)
                + ((qs[i + 2] as usize) << 2)
                + ((qs[i + 3] as usize) << 3);
            bits += crate::mp3_tables::T32_LENS[p] as usize
                + (0..4).filter(|&j| qs[i + j] > 0).count();
            i += 4;
        }
        (bits, big_end / 2, quads, tables)
    }

    fn encode_granule(&self, bw: &mut BitWriter, g: &GranuleData) {
        let slen1 = SLEN1_TAB[SF_COMPRESS] as u32;
        let slen2 = SLEN2_TAB[SF_COMPRESS] as u32;
        for b in 0..6 {
            bw.put(g.sf[b] as u32, slen1);
        }
        for b in 6..11 {
            bw.put(g.sf[b] as u32, slen1);
        }
        for b in 11..16 {
            bw.put(g.sf[b] as u32, slen2);
        }
        for b in 16..21 {
            bw.put(g.sf[b] as u32, slen2);
        }
        let r1 = self.sfb[8] as usize;
        let r2 = self.sfb[14] as usize;
        let big_end = g.big_values * 2;
        let bounds = [0, r1.min(big_end), r2.min(big_end), big_end];
        for r in 0..3 {
            let (lo, hi) = (bounds[r], bounds[r + 1]);
            if hi <= lo {
                continue;
            }
            let tsel = g.tables[r];
            let table: &PairTable = PAIR_TABLES
                .iter()
                .find(|e| e.0 as usize == tsel)
                .copied()
                .unwrap_or(PAIR_TABLES[PAIR_TABLES.len() - 1])
                .1;
            let ylen = table.ylen as usize;
            let mut i = lo;
            while i < hi {
                let idx = g.qs[i] as usize * ylen + g.qs[i + 1] as usize;
                bw.put(table.codes[idx], table.lens[idx] as u32);
                if g.qs[i] > 0 {
                    bw.put(if g.q[i] < 0 { 1 } else { 0 }, 1);
                }
                if g.qs[i + 1] > 0 {
                    bw.put(if g.q[i + 1] < 0 { 1 } else { 0 }, 1);
                }
                i += 2;
            }
        }
        let c1_end = big_end + g.quads * 4;
        let mut i = big_end;
        while i < c1_end {
            let p = g.qs[i] as usize
                + ((g.qs[i + 1] as usize) << 1)
                + ((g.qs[i + 2] as usize) << 2)
                + ((g.qs[i + 3] as usize) << 3);
            bw.put(
                crate::mp3_tables::T32_CODES[p],
                crate::mp3_tables::T32_LENS[p] as u32,
            );
            for j in 0..4 {
                if g.qs[i + j] > 0 {
                    bw.put(if g.q[i + j] < 0 { 1 } else { 0 }, 1);
                }
            }
            i += 4;
        }
    }

    /// Encode one frame: `pcm_ch[ch]` holds 1152 samples per channel.
    fn encode_frame(&mut self, pcm_ch: &[Vec<i16>]) -> Vec<u8> {
        let nch = self.channels;
        // Analysis + MDCT for both granules of both channels.
        let mut mdct_data: Vec<Vec<Vec<f64>>> = vec![Vec::new(), Vec::new()];
        for ch in 0..nch {
            let pcm: Vec<f64> = pcm_ch[ch].iter().map(|&s| s as f64).collect();
            for gr in 0..2 {
                let sb = self.pqmf_granule(ch, &pcm[gr * 576..(gr + 1) * 576]);
                let coef = self.mdct(&self.prev_sb[ch], &sb);
                self.prev_sb[ch] = sb;
                mdct_data[ch].push(coef);
            }
        }
        // Frame size and padding (cumulative-average scheme).
        let base = (144 * self.bitrate * 1000) / self.out_rate;
        self.pad_acc += (144 * self.bitrate * 1000) % self.out_rate;
        let mut padding = 0u32;
        if self.pad_acc >= self.out_rate {
            padding = 1;
            self.pad_acc -= self.out_rate;
        }
        let frame_len = (base + padding) as usize;
        let side_bytes = if nch == 2 { 32 } else { 17 };
        let capacity_bits = (frame_len - 4 - side_bytes) * 8;
        // Initial global gains from granule peaks.
        let mut ggs = [[0i32; 2]; 2];
        for ch in 0..nch {
            for gr in 0..2 {
                let mut peak = 0.0f64;
                for &v in &mdct_data[ch][gr] {
                    if v.abs() > peak {
                        peak = v.abs();
                    }
                }
                let gg = 210 + (4.0 * (peak.max(1e-9) / QMAX_DEQ).log2()).ceil() as i32;
                ggs[ch][gr] = gg.clamp(0, 255);
            }
        }
        // Quantize, bumping the greediest granule's global gain until
        // the frame fits its byte budget.
        let mut results: Vec<Vec<Option<GranuleData>>> = vec![vec![None, None], vec![None, None]];
        for _ in 0..60 {
            let mut total = 0usize;
            for ch in 0..nch {
                for gr in 0..2 {
                    let (q, qs, sf) = self.quantize(&mdct_data[ch][gr], ggs[ch][gr]);
                    let (bits, big_values, quads, tables) = self.granule_bits(&qs);
                    total += PART2_BITS + bits;
                    results[ch][gr] = Some(GranuleData {
                        q,
                        qs,
                        sf,
                        part3_bits: bits,
                        big_values,
                        quads,
                        tables,
                    });
                }
            }
            if total <= capacity_bits {
                break;
            }
            let mut worst: Option<(usize, usize, usize)> = None;
            for ch in 0..nch {
                for gr in 0..2 {
                    let b = results[ch][gr].as_ref().unwrap().part3_bits;
                    if worst.map(|(_, _, wb)| b > wb).unwrap_or(true) {
                        worst = Some((ch, gr, b));
                    }
                }
            }
            let (wch, wgr, _) = worst.unwrap();
            if ggs[wch][wgr] >= 255 {
                break;
            }
            ggs[wch][wgr] += 1;
        }
        // Serialize.
        let mut bw = BitWriter::new();
        bw.put(0x7ff, 11);
        bw.put(3, 2); // MPEG-1
        bw.put(1, 2); // Layer III
        bw.put(1, 1); // no CRC
        bw.put(self.br_index, 4);
        bw.put(self.sr_index as u32, 2);
        bw.put(padding, 1);
        bw.put(0, 1); // private
        bw.put(if nch == 2 { 0 } else { 3 }, 2); // mode
        bw.put(0, 2); // mode ext
        bw.put(0, 1); // copyright
        bw.put(0, 1); // original
        bw.put(0, 2); // emphasis
        bw.put(0, 9); // main_data_begin (no reservoir)
        bw.put(0, if nch == 2 { 3 } else { 5 }); // private bits
        for _ch in 0..nch {
            bw.put(0, 4); // scfsi
        }
        for gr in 0..2 {
            for ch in 0..nch {
                let g = results[ch][gr].as_ref().unwrap();
                bw.put((PART2_BITS + g.part3_bits) as u32, 12);
                bw.put(g.big_values as u32, 9);
                bw.put(ggs[ch][gr] as u32, 8);
                bw.put(SF_COMPRESS as u32, 4);
                bw.put(0, 1); // window switching: long blocks
                for t in g.tables.iter() {
                    bw.put(*t as u32, 5);
                }
                bw.put(7, 4); // region0_count
                bw.put(5, 3); // region1_count
                bw.put(0, 1); // preflag
                bw.put(0, 1); // scalefac_scale
                bw.put(0, 1); // count1table_select
            }
        }
        for gr in 0..2 {
            for ch in 0..nch {
                let g = results[ch][gr].as_ref().unwrap();
                self.encode_granule(&mut bw, g);
            }
        }
        bw.pad_to_byte();
        let mut out = bw.bytes;
        out.resize(frame_len, 0);
        out.truncate(frame_len);
        out
    }

    /// Move input-rate PCM through the resampler into `pending_out`
    /// (no-op copy when the rate is already an MPEG-1 rate).
    fn pump_resampler(&mut self, final_flush: bool) {
        if self.in_rate == self.out_rate {
            self.pending_out.extend_from_slice(&self.pending_in);
            self.pending_in.clear();
            return;
        }
        let nch = self.channels;
        if nch == 0 {
            return;
        }
        if final_flush && !self.pending_in.is_empty() {
            // Duplicate the last frame so the interpolator can run to
            // the end of the stream.
            let frames = self.pending_in.len() / nch;
            let last: Vec<i16> = self.pending_in[(frames - 1) * nch..].to_vec();
            self.pending_in.extend_from_slice(&last);
        }
        let step = self.in_rate as f64 / self.out_rate as f64;
        loop {
            let frames = self.pending_in.len() / nch;
            let i0 = self.resamp_pos.floor() as usize;
            if i0 + 1 >= frames {
                break;
            }
            let frac = self.resamp_pos - i0 as f64;
            for c in 0..nch {
                let a = self.pending_in[i0 * nch + c] as f64;
                let b = self.pending_in[(i0 + 1) * nch + c] as f64;
                self.pending_out
                    .push((a + (b - a) * frac).round().clamp(-32768.0, 32767.0) as i16);
            }
            self.resamp_pos += step;
        }
        let drop_frames = self.resamp_pos.floor() as usize;
        if drop_frames > 0 {
            let keep_from = (drop_frames * nch).min(self.pending_in.len());
            self.pending_in.drain(..keep_from);
            self.resamp_pos -= drop_frames as f64;
        }
    }

    fn drain_frames(&mut self, out: &mut Vec<u8>, partial_ok: bool) {
        let frame_samples = 1152 * self.channels;
        while self.pending_out.len() >= frame_samples
            || (partial_ok && !self.pending_out.is_empty())
        {
            let mut chunk: Vec<i16> = self.pending_out.drain(..frame_samples.min(self.pending_out.len())).collect();
            chunk.resize(frame_samples, 0);
            let mut pcm_ch: Vec<Vec<i16>> = Vec::new();
            for c in 0..self.channels {
                let mut v = Vec::with_capacity(1152);
                for i in 0..1152 {
                    v.push(chunk[i * self.channels + c]);
                }
                pcm_ch.push(v);
            }
            let frame = self.encode_frame(&pcm_ch);
            out.extend_from_slice(&frame);
            if self.pending_out.is_empty() {
                break;
            }
        }
    }
}

impl Default for ShineMp3Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Mp3Encoder for ShineMp3Encoder {
    fn configure(&mut self, sample_rate: u32, channels: u16, bitrate_kbps: i32) -> CvtResult<()> {
        if channels != 1 && channels != 2 {
            return Err(Error::UnsupportedCodec(format!(
                "MP3 encoding of {channels} channels unsupported"
            )));
        }
        self.channels = channels as usize;
        self.in_rate = sample_rate;
        self.out_rate = match sample_rate {
            44100 | 48000 | 32000 => sample_rate,
            _ => 44100,
        };
        self.sr_index = match self.out_rate {
            44100 => 0,
            48000 => 1,
            _ => 2,
        };
        self.sfb = SFB_LONG[self.sr_index];
        let want = bitrate_kbps.max(1) as u32;
        let mut chosen = 320u32;
        let mut index = 14u32;
        for (i, &b) in BITRATES.iter().enumerate() {
            if b >= want {
                chosen = b;
                index = (i + 1) as u32;
                break;
            }
        }
        self.bitrate = chosen;
        self.br_index = index;
        self.hist = vec![vec![0.0; 512]; self.channels];
        self.prev_sb = vec![[[0.0; 18]; 32]; self.channels];
        self.pad_acc = 0;
        self.pending_in.clear();
        self.pending_out.clear();
        self.resamp_pos = 0.0;
        self.configured = true;
        Ok(())
    }

    fn encode(&mut self, pcm: &[i16]) -> CvtResult<Vec<u8>> {
        if !self.configured {
            return Err(Error::Parse("MP3 encoder used before configure".into()));
        }
        self.pending_in.extend_from_slice(pcm);
        self.pump_resampler(false);
        let mut out = Vec::new();
        self.drain_frames(&mut out, false);
        Ok(out)
    }

    fn flush(&mut self) -> CvtResult<Vec<u8>> {
        if !self.configured {
            return Err(Error::Parse("MP3 encoder used before configure".into()));
        }
        self.pump_resampler(true);
        let mut out = Vec::new();
        self.drain_frames(&mut out, true);
        Ok(out)
    }
}

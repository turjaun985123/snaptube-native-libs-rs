//! Minimal MP4 (ISO-BMFF) reader for the M4A side of the pipeline:
//! track/sample-table parsing (the design follows the sibling
//! `libvideo-rs` parser — reimplemented here, not depended on), the
//! AAC configuration inside the `mp4a` sample entry (`esds` /
//! AudioSpecificConfig), and `udta/meta/ilst` metadata (the data the
//! original reads and writes through `mp4ff` + `M4AMeta`).
//!
//! Only what the conversion pipeline needs is interpreted; every other
//! box is skipped by size. Sample *data* is never copied by the parser —
//! only offsets and sizes are recorded.

use crate::error::{CvtResult, Error};

fn perr<T>(msg: impl Into<String>) -> CvtResult<T> {
    Err(Error::Parse(msg.into()))
}

/// One audio sample (one AAC frame in an M4A file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// Byte offset of the sample inside its source file.
    pub offset: u64,
    /// Byte size.
    pub size: u32,
    /// Decode timestamp, in the track's timescale.
    pub dts: i64,
    /// Presentation offset (`cts - dts`), in the track's timescale.
    pub cts_offset: i64,
    /// Sample duration, in the track's timescale.
    pub duration: u32,
    /// True when the sample is a sync sample (always true with no `stss`).
    pub sync: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackKind {
    Video,
    Audio,
    Other,
}

/// A parsed track with its complete sample table.
#[derive(Debug, Clone)]
pub struct Track {
    pub kind: TrackKind,
    pub track_id: u32,
    /// Media timescale (units per second).
    pub timescale: u32,
    /// Declared media duration in timescale units (0 if unknown).
    pub duration_units: u64,
    /// Four-character codec id of the first sample entry (e.g. `mp4a`).
    pub codec: String,
    /// Full `stsd` box, kept verbatim (the DASH combiner reuses it).
    pub stsd_box: Vec<u8>,
    /// Channel count from the `mp4a` sample entry (0 if not audio/unknown).
    pub channels: u16,
    /// Sample rate in Hz: from the `mp4a` sample entry, refined by the
    /// AudioSpecificConfig when one is present.
    pub sample_rate: u32,
    /// Raw AudioSpecificConfig bytes from the `esds` (empty if absent).
    pub audio_specific_config: Vec<u8>,
    pub samples: Vec<Sample>,
}

impl Track {
    /// Total duration in timescale units, from the sample table.
    pub fn computed_duration(&self) -> u64 {
        self.samples.iter().map(|s| s.duration as u64).sum()
    }
    /// Duration in seconds (sample table first, declared duration fallback).
    pub fn duration_secs(&self) -> f64 {
        if self.timescale == 0 {
            return 0.0;
        }
        let units = match self.computed_duration() {
            0 => self.duration_units,
            d => d,
        };
        units as f64 / self.timescale as f64
    }
}

/// One `ilst` metadata value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaValue {
    /// UTF-8 / UTF-16 text (datatype 1 or 2 in the `data` box).
    Text(String),
    /// Raw bytes (cover art is datatype 13 = JPEG, 14 = PNG; lyrics are
    /// stored as text under the `©lyr` key by the original).
    Bytes(Vec<u8>),
}

/// A parsed MP4 file: its `ftyp` (if any), tracks and metadata items.
#[derive(Debug, Clone)]
pub struct Mp4File {
    pub ftyp_box: Option<Vec<u8>>,
    pub tracks: Vec<Track>,
    /// `(key, value)` pairs from `moov/udta/meta/ilst` (or `moov/meta/ilst`),
    /// in file order. Keys are the raw 4-byte item names (e.g. `©nam`).
    pub metadata: Vec<(String, MetaValue)>,
}

impl Mp4File {
    /// First audio track, whatever its codec.
    pub fn audio_track(&self) -> Option<&Track> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Audio)
    }
    /// First AAC (`mp4a`) audio track — the only kind the original converts.
    pub fn aac_track(&self) -> Option<&Track> {
        self.tracks
            .iter()
            .find(|t| t.kind == TrackKind::Audio && t.codec == "mp4a")
    }
    /// First metadata value for a key (e.g. `"©nam"`, `"©lyr"`).
    pub fn meta(&self, key: &str) -> Option<&MetaValue> {
        self.metadata.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    /// Lyrics: the `©lyr` item as text, if present.
    pub fn lyrics(&self) -> Option<&str> {
        match self.meta("\u{a9}lyr") {
            Some(MetaValue::Text(s)) => Some(s.as_str()),
            _ => None,
        }
    }
}

// ---------- low-level box walking ----------

#[derive(Debug, Clone)]
pub(crate) struct BoxRef {
    pub typ: [u8; 4],
    pub start: usize,
    pub content: usize,
    pub end: usize,
}

pub(crate) fn iter_boxes(data: &[u8], mut pos: usize, end: usize) -> CvtResult<Vec<BoxRef>> {
    let mut out = Vec::new();
    while pos + 8 <= end {
        let size32 = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap());
        let typ: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        let (size, header) = match size32 {
            1 => {
                if pos + 16 > end {
                    return perr("truncated largesize box");
                }
                (
                    u64::from_be_bytes(data[pos + 8..pos + 16].try_into().unwrap()),
                    16,
                )
            }
            0 => ((end - pos) as u64, 8),
            s => (s as u64, 8),
        };
        if size < header as u64 || pos as u64 + size > end as u64 {
            return perr(format!(
                "box {} has invalid size {}",
                String::from_utf8_lossy(&typ),
                size
            ));
        }
        out.push(BoxRef {
            typ,
            start: pos,
            content: pos + header,
            end: pos + size as usize,
        });
        pos += size as usize;
    }
    Ok(out)
}

pub(crate) fn find<'a>(boxes: &'a [BoxRef], typ: &[u8; 4]) -> Option<&'a BoxRef> {
    boxes.iter().find(|b| &b.typ == typ)
}

/// True when the file's first box is `ftyp` — the exact check the
/// original performs in `Transcode::trans(long, _tagConvertParams*)`
/// (it reads 8 bytes and compares bytes 4..8 against `"ftyp"`).
pub fn starts_with_ftyp(data: &[u8]) -> bool {
    data.len() >= 8 && &data[4..8] == b"ftyp"
}

struct Cursor<'a> {
    d: &'a [u8],
    p: usize,
}
impl<'a> Cursor<'a> {
    fn new(d: &'a [u8], p: usize) -> Self {
        Cursor { d, p }
    }
    fn u8(&mut self) -> CvtResult<u8> {
        if self.p + 1 > self.d.len() {
            return perr("unexpected eof");
        }
        let v = self.d[self.p];
        self.p += 1;
        Ok(v)
    }
    fn u16(&mut self) -> CvtResult<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> CvtResult<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> CvtResult<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> CvtResult<&'a [u8]> {
        if self.p + n > self.d.len() {
            return perr("unexpected eof");
        }
        let s = &self.d[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn skip(&mut self, n: usize) -> CvtResult<()> {
        self.take(n).map(|_| ())
    }
}

/// Parse a complete (non-fragmented) MP4 file held in memory.
pub fn parse(data: &[u8]) -> CvtResult<Mp4File> {
    if !starts_with_ftyp(data) {
        return Err(Error::NotMp4);
    }
    let top = iter_boxes(data, 0, data.len())?;
    let ftyp_box = find(&top, b"ftyp").map(|b| data[b.start..b.end].to_vec());
    let moov = find(&top, b"moov").ok_or_else(|| Error::Parse("no moov box".into()))?;
    let moov_boxes = iter_boxes(data, moov.content, moov.end)?;
    let mut tracks = Vec::new();
    for trak in moov_boxes.iter().filter(|b| &b.typ == b"trak") {
        tracks.push(parse_trak(data, trak)?);
    }
    if tracks.is_empty() {
        return perr("no tracks in moov");
    }
    let metadata = parse_metadata(data, &moov_boxes);
    Ok(Mp4File {
        ftyp_box,
        tracks,
        metadata,
    })
}

const MAX_SAMPLES: usize = 10_000_000;

fn parse_trak(data: &[u8], trak: &BoxRef) -> CvtResult<Track> {
    let boxes = iter_boxes(data, trak.content, trak.end)?;
    let mut track_id = 0u32;
    if let Some(tkhd) = find(&boxes, b"tkhd") {
        let mut c = Cursor::new(data, tkhd.content);
        let version = c.u8()?;
        c.skip(3)?;
        if version == 1 {
            c.skip(16)?;
            track_id = c.u32()?;
        } else {
            c.skip(8)?;
            track_id = c.u32()?;
        }
    }
    let mdia = find(&boxes, b"mdia").ok_or_else(|| Error::Parse("trak without mdia".into()))?;
    let mdia_boxes = iter_boxes(data, mdia.content, mdia.end)?;
    let mdhd = find(&mdia_boxes, b"mdhd").ok_or_else(|| Error::Parse("mdia without mdhd".into()))?;
    let (timescale, duration_units) = {
        let mut c = Cursor::new(data, mdhd.content);
        let version = c.u8()?;
        c.skip(3)?;
        if version == 1 {
            c.skip(16)?;
            let ts = c.u32()?;
            let dur = c.u64()?;
            (ts, dur)
        } else {
            c.skip(8)?;
            let ts = c.u32()?;
            let dur = c.u32()? as u64;
            (ts, dur)
        }
    };
    if timescale == 0 {
        return perr("track timescale is zero");
    }
    let hdlr = find(&mdia_boxes, b"hdlr").ok_or_else(|| Error::Parse("mdia without hdlr".into()))?;
    let kind = {
        let mut c = Cursor::new(data, hdlr.content);
        c.skip(4)?; // version/flags
        c.skip(4)?; // pre_defined
        let h: [u8; 4] = c.take(4)?.try_into().unwrap();
        match &h {
            b"vide" => TrackKind::Video,
            b"soun" => TrackKind::Audio,
            _ => TrackKind::Other,
        }
    };
    let minf = find(&mdia_boxes, b"minf").ok_or_else(|| Error::Parse("mdia without minf".into()))?;
    let minf_boxes = iter_boxes(data, minf.content, minf.end)?;
    let stbl = find(&minf_boxes, b"stbl").ok_or_else(|| Error::Parse("minf without stbl".into()))?;
    let stbl_boxes = iter_boxes(data, stbl.content, stbl.end)?;
    let stsd = find(&stbl_boxes, b"stsd").ok_or_else(|| Error::Parse("stbl without stsd".into()))?;
    let stsd_box = data[stsd.start..stsd.end].to_vec();
    let entry = parse_sample_entry(data, stsd)?;
    let samples = build_samples(data, &stbl_boxes)?;
    Ok(Track {
        kind,
        track_id,
        timescale,
        duration_units,
        codec: entry.codec,
        stsd_box,
        channels: entry.channels,
        sample_rate: entry.sample_rate,
        audio_specific_config: entry.asc,
        samples,
    })
}

struct SampleEntry {
    codec: String,
    channels: u16,
    sample_rate: u32,
    asc: Vec<u8>,
}

/// Parse the first `stsd` entry; for `mp4a`, also read the channel /
/// sample-rate fields and hunt for the `esds` child box.
fn parse_sample_entry(data: &[u8], stsd: &BoxRef) -> CvtResult<SampleEntry> {
    let mut c = Cursor::new(data, stsd.content);
    c.skip(4)?; // version/flags
    let count = c.u32()?;
    if count == 0 {
        return perr("stsd has no entries");
    }
    let entry_size = c.u32()? as usize;
    let entry_start = c.p;
    let cc = c.take(4)?;
    let codec = String::from_utf8_lossy(cc).into_owned();
    let mut out = SampleEntry {
        codec: codec.clone(),
        channels: 0,
        sample_rate: 0,
        asc: Vec::new(),
    };
    if codec == "mp4a" {
        // AudioSampleEntry: reserved(6) data_ref(2) version(2) revision(2)
        // vendor(4) channels(2) samplesize(2) compression(2) packet(2)
        // samplerate(4, 16.16 fixed point), then child boxes.
        let mut a = Cursor::new(data, entry_start);
        a.skip(4 + 6 + 2 + 2 + 2 + 4)?;
        out.channels = a.u16()?;
        a.skip(2 + 2 + 2)?;
        let rate_fixed = a.u32()?;
        out.sample_rate = rate_fixed >> 16;
        // Child boxes live inside the entry, after the format field
        // (4 bytes) plus the 28 bytes of AudioSampleEntry fields.
        let child_start = entry_start + 32;
        let entry_end = entry_start
            .saturating_add(entry_size)
            .min(stsd.end);
        if child_start < entry_end {
            if let Ok(children) = iter_boxes(data, child_start, entry_end) {
                if let Some(esds) = find(&children, b"esds") {
                    out.asc = parse_esds_asc(&data[esds.content..esds.end]);
                    if let Some((rate, ch)) = parse_asc(&out.asc) {
                        if rate > 0 {
                            out.sample_rate = rate;
                        }
                        if ch > 0 {
                            out.channels = ch as u16;
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Walk the MPEG-4 descriptor tree inside an `esds` payload and return
/// the DecoderSpecificInfo (descriptor `0x05`) payload — for AAC that is
/// the AudioSpecificConfig. Empty when not found.
fn parse_esds_asc(esds: &[u8]) -> Vec<u8> {
    // Skip version/flags (4), then descriptors: tag(1) + variable length.
    let mut p = 4usize;
    while p < esds.len() {
        let tag = esds[p];
        p += 1;
        // descriptor length: up to 4 bytes, 7 bits each, high bit = more
        let mut len = 0usize;
        for _ in 0..4 {
            if p >= esds.len() {
                return Vec::new();
            }
            let b = esds[p];
            p += 1;
            len = (len << 7) | (b & 0x7f) as usize;
            if b & 0x80 == 0 {
                break;
            }
        }
        if p + len > esds.len() {
            return Vec::new();
        }
        match tag {
            0x05 => return esds[p..p + len].to_vec(),
            0x03 => {
                // ES_Descriptor: skip ES_ID(2) + flags(1) (+ optional
                // fields only when flag bits are set; the common file
                // layout has flags == 0), then descend into sub-descriptors.
                if len < 3 {
                    return Vec::new();
                }
                let flags = esds[p + 2];
                if flags != 0 {
                    return Vec::new();
                }
                return parse_esds_asc_inner(&esds[p + 3..p + len]);
            }
            0x04 => {
                // DecoderConfigDescriptor: 13 fixed bytes, then descend.
                if len < 13 {
                    return Vec::new();
                }
                return parse_esds_asc_inner(&esds[p + 13..p + len]);
            }
            _ => {}
        }
        p += len;
    }
    Vec::new()
}

fn parse_esds_asc_inner(slice: &[u8]) -> Vec<u8> {
    // Reuse the walker by pretending the slice is a descriptor stream:
    // wrap it behind a fake 4-byte version/flags prefix.
    let mut buf = Vec::with_capacity(slice.len() + 4);
    buf.extend_from_slice(&[0, 0, 0, 0]);
    buf.extend_from_slice(slice);
    parse_esds_asc(&buf)
}

/// Sample rates by AudioSpecificConfig sampling-frequency index.
const ASC_RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

/// Parse an AudioSpecificConfig: returns `(sample_rate, channels)`.
/// Layout: audioObjectType(5) samplingFrequencyIndex(4)
/// [explicit rate(24) when index == 15] channelConfiguration(4).
/// SBR/PS extensions after the GASpecificConfig are not interpreted.
///
/// Two behaviours relative to the binary's
/// `AudioSpecificConfigFromBitfile` (ELF `0x5170c`, REA audit):
/// a parsed channelConfiguration of 1 is forced to 2, exactly as the
/// binary does; but for an explicit-frequency ASC (index 15) this
/// port returns the explicit 24-bit rate, whereas the binary skips
/// that field and still assigns `get_sample_rate(15)` — a deliberate,
/// documented deviation (see README, "`parse_asc` notes").
pub fn parse_asc(asc: &[u8]) -> Option<(u32, u8)> {
    // MSB-first bit reader over the ASC bytes.
    fn get_bits(asc: &[u8], pos: usize, n: usize) -> Option<u32> {
        let mut v: u32 = 0;
        for i in 0..n {
            let bit = pos + i;
            let byte = *asc.get(bit / 8)?;
            v = (v << 1) | ((byte >> (7 - (bit % 8))) & 1) as u32;
        }
        Some(v)
    }
    let _audio_object_type = get_bits(asc, 0, 5)?;
    let sf_index = get_bits(asc, 5, 4)? as usize;
    let (rate, chan_pos) = if sf_index == 15 {
        // Explicit 24-bit sampling frequency follows the index.
        (get_bits(asc, 9, 24)?, 33)
    } else {
        (*ASC_RATES.get(sf_index)?, 9)
    };
    let channels = get_bits(asc, chan_pos, 4)? as u8;
    // The binary's ASC parser forces mono to stereo after parsing
    // (decompiled `AudioSpecificConfigFromBitfile`, ELF 0x5170c):
    //   if (param_2[0x10] == 1) param_2[0x10] = 2;
    let channels = if channels == 1 { 2 } else { channels };
    Some((rate, channels))
}

fn parse_metadata(data: &[u8], moov_boxes: &[BoxRef]) -> Vec<(String, MetaValue)> {
    // meta may sit directly under moov, or under moov/udta.
    let meta = find(moov_boxes, b"meta").cloned().or_else(|| {
        let udta = find(moov_boxes, b"udta")?;
        let inner = iter_boxes(data, udta.content, udta.end).ok()?;
        find(&inner, b"meta").cloned()
    });
    let Some(meta) = meta else {
        return Vec::new();
    };
    // meta is a full box: 4 bytes of version/flags before its children.
    let Ok(inner) = iter_boxes(data, meta.content + 4, meta.end) else {
        return Vec::new();
    };
    let Some(ilst) = find(&inner, b"ilst") else {
        return Vec::new();
    };
    let Ok(items) = iter_boxes(data, ilst.content, ilst.end) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in &items {
        // Item names are byte strings (e.g. 0xA9 + "nam" for ©nam);
        // decode byte-per-char (Latin-1) so 0xA9 becomes '©' (U+00A9)
        // instead of a lossy-UTF-8 replacement character.
        let key: String = item.typ.iter().map(|b| *b as char).collect();
        let Ok(children) = iter_boxes(data, item.content, item.end) else {
            continue;
        };
        let Some(dat) = find(&children, b"data") else {
            continue;
        };
        // data box content: datatype(4) + locale(4) + value.
        if dat.content + 8 > dat.end {
            continue;
        }
        let dtype = u32::from_be_bytes(data[dat.content..dat.content + 4].try_into().unwrap()) & 0x00ff_ffff;
        let raw = &data[dat.content + 8..dat.end];
        let value = match dtype {
            1 => MetaValue::Text(String::from_utf8_lossy(raw).into_owned()),
            2 => {
                // UTF-16BE
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                MetaValue::Text(String::from_utf16_lossy(&units))
            }
            _ => MetaValue::Bytes(raw.to_vec()),
        };
        out.push((key, value));
    }
    out
}

/// Extract just the first track's `stsd` box and timescale from a `moov`
/// (used by the DASH combiner, whose files have `moof` boxes and so are
/// rejected by [`parse`]). Returns `(stsd_box, timescale, codec)`.
pub fn moov_first_track(data: &[u8]) -> CvtResult<(Vec<u8>, u32, String)> {
    let top = iter_boxes(data, 0, data.len())?;
    let moov = find(&top, b"moov").ok_or_else(|| Error::Parse("no moov box".into()))?;
    let moov_boxes = iter_boxes(data, moov.content, moov.end)?;
    let trak = find(&moov_boxes, b"trak").ok_or_else(|| Error::Parse("no trak box".into()))?;
    let boxes = iter_boxes(data, trak.content, trak.end)?;
    let mdia = find(&boxes, b"mdia").ok_or_else(|| Error::Parse("trak without mdia".into()))?;
    let mdia_boxes = iter_boxes(data, mdia.content, mdia.end)?;
    let mdhd = find(&mdia_boxes, b"mdhd").ok_or_else(|| Error::Parse("mdia without mdhd".into()))?;
    let timescale = {
        let mut c = Cursor::new(data, mdhd.content);
        let version = c.u8()?;
        c.skip(3)?;
        if version == 1 {
            c.skip(16)?;
            c.u32()?
        } else {
            c.skip(8)?;
            c.u32()?
        }
    };
    let minf = find(&mdia_boxes, b"minf").ok_or_else(|| Error::Parse("mdia without minf".into()))?;
    let minf_boxes = iter_boxes(data, minf.content, minf.end)?;
    let stbl = find(&minf_boxes, b"stbl").ok_or_else(|| Error::Parse("minf without stbl".into()))?;
    let stbl_boxes = iter_boxes(data, stbl.content, stbl.end)?;
    let stsd = find(&stbl_boxes, b"stsd").ok_or_else(|| Error::Parse("stbl without stsd".into()))?;
    let entry = parse_sample_entry(data, stsd)?;
    Ok((data[stsd.start..stsd.end].to_vec(), timescale, entry.codec))
}

fn expand_runs(runs: &[(u32, u32)], cap: usize) -> CvtResult<Vec<u32>> {
    let total: u64 = runs.iter().map(|(n, _)| *n as u64).sum();
    if total > cap as u64 {
        return perr("sample table too large");
    }
    let mut out = Vec::with_capacity(total as usize);
    for (n, v) in runs {
        out.extend(std::iter::repeat(*v).take(*n as usize));
    }
    Ok(out)
}

fn read_runs(data: &[u8], b: &BoxRef) -> CvtResult<Vec<(u32, u32)>> {
    let mut c = Cursor::new(data, b.content);
    c.skip(4)?; // version/flags
    let n = c.u32()?;
    if n > 1_000_000 {
        return perr("run table too large");
    }
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        out.push((c.u32()?, c.u32()?));
    }
    Ok(out)
}

fn build_samples(data: &[u8], stbl: &[BoxRef]) -> CvtResult<Vec<Sample>> {
    let stsz = find(stbl, b"stsz").ok_or_else(|| Error::Parse("no stsz".into()))?;
    let sizes: Vec<u32> = {
        let mut c = Cursor::new(data, stsz.content);
        c.skip(4)?;
        let fixed = c.u32()?;
        let count = c.u32()? as usize;
        if count > MAX_SAMPLES {
            return perr("too many samples");
        }
        if fixed != 0 {
            vec![fixed; count]
        } else {
            let mut v = Vec::with_capacity(count);
            for _ in 0..count {
                v.push(c.u32()?);
            }
            v
        }
    };
    let n = sizes.len();
    let stts = find(stbl, b"stts").ok_or_else(|| Error::Parse("no stts".into()))?;
    let durations = expand_runs(&read_runs(data, stts)?, MAX_SAMPLES)?;
    if durations.len() < n {
        return perr("stts shorter than sample count");
    }
    let cts_offsets: Vec<i64> = if let Some(ctts) = find(stbl, b"ctts") {
        let mut c = Cursor::new(data, ctts.content);
        let version = c.u8()?;
        c.skip(3)?;
        let cnt = c.u32()?;
        let mut runs = Vec::with_capacity(cnt as usize);
        for _ in 0..cnt {
            runs.push((c.u32()?, c.u32()?));
        }
        let raw = expand_runs(&runs, MAX_SAMPLES)?;
        raw.iter()
            .map(|v| {
                if version == 1 {
                    *v as i32 as i64
                } else {
                    *v as i64
                }
            })
            .collect()
    } else {
        vec![0; n]
    };
    let sync_set: Option<std::collections::HashSet<u32>> = if let Some(stss) = find(stbl, b"stss") {
        let mut c = Cursor::new(data, stss.content);
        c.skip(4)?;
        let cnt = c.u32()?;
        let mut set = std::collections::HashSet::with_capacity(cnt as usize);
        for _ in 0..cnt {
            set.insert(c.u32()?);
        }
        Some(set)
    } else {
        None
    };
    let chunk_offsets: Vec<u64> = if let Some(stco) = find(stbl, b"stco") {
        let mut c = Cursor::new(data, stco.content);
        c.skip(4)?;
        let cnt = c.u32()?;
        let mut v = Vec::with_capacity(cnt as usize);
        for _ in 0..cnt {
            v.push(c.u32()? as u64);
        }
        v
    } else if let Some(co64) = find(stbl, b"co64") {
        let mut c = Cursor::new(data, co64.content);
        c.skip(4)?;
        let cnt = c.u32()?;
        let mut v = Vec::with_capacity(cnt as usize);
        for _ in 0..cnt {
            v.push(c.u64()?);
        }
        v
    } else {
        return perr("no stco/co64");
    };
    let stsc = find(stbl, b"stsc").ok_or_else(|| Error::Parse("no stsc".into()))?;
    let stsc_runs = {
        let mut c = Cursor::new(data, stsc.content);
        c.skip(4)?;
        let cnt = c.u32()?;
        let mut v = Vec::with_capacity(cnt as usize);
        for _ in 0..cnt {
            v.push((c.u32()?, c.u32()?, c.u32()?));
        }
        v
    };
    let mut samples_per_chunk = vec![0u32; chunk_offsets.len()];
    for (i, spc) in samples_per_chunk.iter_mut().enumerate() {
        let chunk_no = (i + 1) as u32;
        let mut chosen = 0u32;
        for (first, per, _desc) in &stsc_runs {
            if *first <= chunk_no {
                chosen = *per;
            } else {
                break;
            }
        }
        *spc = chosen;
    }
    let mut samples: Vec<Sample> = Vec::with_capacity(n);
    let mut dts: i64 = 0;
    let mut idx = 0usize;
    for (ci, off) in chunk_offsets.iter().enumerate() {
        let mut pos = *off;
        for _ in 0..samples_per_chunk[ci] {
            if idx >= n {
                return perr("sample tables inconsistent (overflow)");
            }
            let size = sizes[idx];
            samples.push(Sample {
                offset: pos,
                size,
                dts,
                cts_offset: cts_offsets.get(idx).copied().unwrap_or(0),
                duration: durations[idx],
                sync: sync_set
                    .as_ref()
                    .map(|s| s.contains(&((idx + 1) as u32)))
                    .unwrap_or(true),
            });
            pos += size as u64;
            dts += durations[idx] as i64;
            idx += 1;
        }
    }
    if idx != n {
        return perr("sample tables inconsistent (count mismatch)");
    }
    Ok(samples)
}

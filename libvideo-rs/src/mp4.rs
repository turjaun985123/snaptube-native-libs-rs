//! Minimal, allocation-careful MP4 (ISO-BMFF) reader: just enough to find
//! tracks and build their full sample tables — the Rust equivalent of what
//! `avformat_find_stream_info` + the demuxer gave the original muxer.
//!
//! Only the boxes a remux needs are interpreted (`moov/trak/mdia/minf/stbl`
//! sample tables, `stsd`, `hdlr`, media headers). Everything else is skipped
//! by size. Fragmented MP4 (`moof`) is rejected, exactly the class of input
//! the original's progressive-download pipeline never produced.

use std::fmt;

/// A parse failure (mapped by callers to the original's format codes).
#[derive(Debug, Clone)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mp4 parse error: {}", self.0)
    }
}
impl std::error::Error for ParseError {}

type PResult<T> = Result<T, ParseError>;

fn perr<T>(msg: impl Into<String>) -> PResult<T> {
    Err(ParseError(msg.into()))
}

/// One media sample (one video frame / one audio frame).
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
    /// True for keyframes (video); always true when no `stss` exists.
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
    /// ISO-639-2/T language code packed as in `mdhd`.
    pub language: u16,
    /// Display width, 16.16 fixed point (video; 0 for audio).
    pub width_fixed: u32,
    /// Display height, 16.16 fixed point (video; 0 for audio).
    pub height_fixed: u32,
    /// Full `stsd` box, copied verbatim into outputs.
    pub stsd_box: Vec<u8>,
    /// Full `hdlr` box, copied verbatim.
    pub hdlr_box: Vec<u8>,
    /// Full `vmhd`/`smhd` box, copied verbatim.
    pub media_header_box: Vec<u8>,
    /// Four-character codec id of the first sample entry (e.g. `avc1`, `mp4a`).
    pub codec: String,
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
    /// Average frame rate (samples per second), 0 when unknown.
    pub fn avg_fps(&self) -> f64 {
        let secs = self.duration_secs();
        if secs <= 0.0 {
            0.0
        } else {
            self.samples.len() as f64 / secs
        }
    }
}

/// A parsed MP4 file: its `ftyp` (if any) and all tracks.
#[derive(Debug, Clone)]
pub struct Mp4File {
    pub ftyp_box: Option<Vec<u8>>,
    pub tracks: Vec<Track>,
    /// Audio/video codecs seen in the container that this crate does not
    /// remux (WebM inputs only today — e.g. `A_VORBIS`). The muxer turns
    /// these into the original's format-error codes with a clear message
    /// when no supported track of that kind exists. Always empty for MP4
    /// inputs, whose `stsd` entries are copied verbatim whatever they are.
    pub unsupported_codecs: Vec<(TrackKind, String)>,
}

impl Mp4File {
    /// First video track (the original uses only the first).
    pub fn video_track(&self) -> Option<&Track> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Video)
    }
    /// First audio track (the original uses only the first).
    pub fn audio_track(&self) -> Option<&Track> {
        self.tracks.iter().find(|t| t.kind == TrackKind::Audio)
    }
}

// ---------- low-level box walking ----------

struct BoxRef {
    typ: [u8; 4],
    start: usize,   // offset of the box header
    content: usize, // offset of the box content
    end: usize,     // offset just past the box
}

fn iter_boxes(data: &[u8], mut pos: usize, end: usize) -> PResult<Vec<BoxRef>> {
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

fn find<'a>(boxes: &'a [BoxRef], typ: &[u8; 4]) -> Option<&'a BoxRef> {
    boxes.iter().find(|b| &b.typ == typ)
}

struct Cursor<'a> {
    d: &'a [u8],
    p: usize,
}
impl<'a> Cursor<'a> {
    fn new(d: &'a [u8], p: usize) -> Self {
        Cursor { d, p }
    }
    fn u8(&mut self) -> PResult<u8> {
        if self.p + 1 > self.d.len() {
            return perr("unexpected eof");
        }
        let v = self.d[self.p];
        self.p += 1;
        Ok(v)
    }
    fn u16(&mut self) -> PResult<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> PResult<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> PResult<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn take(&mut self, n: usize) -> PResult<&'a [u8]> {
        if self.p + n > self.d.len() {
            return perr("unexpected eof");
        }
        let s = &self.d[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn skip(&mut self, n: usize) -> PResult<()> {
        self.take(n).map(|_| ())
    }
}

/// Parse a complete MP4 file held in memory.
/// (Sample *data* is not copied — only offsets/sizes are recorded.)
pub fn parse(data: &[u8]) -> PResult<Mp4File> {
    let top = iter_boxes(data, 0, data.len())?;
    let ftyp_box = find(&top, b"ftyp").map(|b| data[b.start..b.end].to_vec());
    let moov = find(&top, b"moov").ok_or_else(|| ParseError("no moov box".into()))?;
    if find(&top, b"moof").is_some() {
        return perr("fragmented mp4 (moof) not supported");
    }
    let moov_boxes = iter_boxes(data, moov.content, moov.end)?;
    let mut tracks = Vec::new();
    for trak in moov_boxes.iter().filter(|b| &b.typ == b"trak") {
        tracks.push(parse_trak(data, trak)?);
    }
    if tracks.is_empty() {
        return perr("no tracks in moov");
    }
    Ok(Mp4File {
        ftyp_box,
        tracks,
        unsupported_codecs: Vec::new(),
    })
}

const MAX_SAMPLES: usize = 10_000_000;

fn parse_trak(data: &[u8], trak: &BoxRef) -> PResult<Track> {
    let boxes = iter_boxes(data, trak.content, trak.end)?;
    // --- tkhd: track id + display size ---
    let mut track_id = 0u32;
    let mut width_fixed = 0u32;
    let mut height_fixed = 0u32;
    if let Some(tkhd) = find(&boxes, b"tkhd") {
        let mut c = Cursor::new(data, tkhd.content);
        let version = c.u8()?;
        c.skip(3)?; // flags
        if version == 1 {
            c.skip(16)?;
            track_id = c.u32()?;
            c.skip(4 + 8)?;
        } else {
            c.skip(8)?;
            track_id = c.u32()?;
            c.skip(4 + 4)?;
        }
        // after track_id the caller already skipped reserved+duration (8);
        // remaining: reserved(8) + layer/alt/volume/reserved(8) + matrix(36)
        c.skip(8 + 2 + 2 + 2 + 2 + 36)?;
        width_fixed = c.u32()?;
        height_fixed = c.u32()?;
    }
    let mdia = find(&boxes, b"mdia").ok_or_else(|| ParseError("trak without mdia".into()))?;
    let mdia_boxes = iter_boxes(data, mdia.content, mdia.end)?;
    // --- mdhd ---
    let mdhd = find(&mdia_boxes, b"mdhd").ok_or_else(|| ParseError("mdia without mdhd".into()))?;
    let (timescale, duration_units, language) = {
        let mut c = Cursor::new(data, mdhd.content);
        let version = c.u8()?;
        c.skip(3)?;
        let (ts, dur, lang) = if version == 1 {
            c.skip(16)?;
            let ts = c.u32()?;
            let dur = c.u64()?;
            let lang = c.u16()?;
            (ts, dur, lang)
        } else {
            c.skip(8)?;
            let ts = c.u32()?;
            let dur = c.u32()? as u64;
            let lang = c.u16()?;
            (ts, dur, lang)
        };
        (ts, dur, lang)
    };
    if timescale == 0 {
        return perr("track timescale is zero");
    }
    // --- hdlr ---
    let hdlr = find(&mdia_boxes, b"hdlr").ok_or_else(|| ParseError("mdia without hdlr".into()))?;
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
    // --- minf / stbl ---
    let minf = find(&mdia_boxes, b"minf").ok_or_else(|| ParseError("mdia without minf".into()))?;
    let minf_boxes = iter_boxes(data, minf.content, minf.end)?;
    let media_header_box = minf_boxes
        .first()
        .map(|b| data[b.start..b.end].to_vec())
        .ok_or_else(|| ParseError("empty minf".into()))?;
    let stbl = find(&minf_boxes, b"stbl").ok_or_else(|| ParseError("minf without stbl".into()))?;
    let stbl_boxes = iter_boxes(data, stbl.content, stbl.end)?;
    let stsd = find(&stbl_boxes, b"stsd").ok_or_else(|| ParseError("stbl without stsd".into()))?;
    let stsd_box = data[stsd.start..stsd.end].to_vec();
    let codec = parse_codec(data, stsd)?;
    let samples = build_samples(data, &stbl_boxes)?;
    Ok(Track {
        kind,
        track_id,
        timescale,
        duration_units,
        language,
        width_fixed,
        height_fixed,
        stsd_box,
        hdlr_box: data[hdlr.start..hdlr.end].to_vec(),
        media_header_box,
        codec,
        samples,
    })
}

fn parse_codec(data: &[u8], stsd: &BoxRef) -> PResult<String> {
    let mut c = Cursor::new(data, stsd.content);
    c.skip(4)?; // version/flags
    let count = c.u32()?;
    if count == 0 {
        return perr("stsd has no entries");
    }
    c.skip(4)?; // first entry size
    let cc = c.take(4)?;
    Ok(String::from_utf8_lossy(cc).into_owned())
}

/// Expand a (count, value) run-length table to at most `cap` entries.
fn expand_runs(runs: &[(u32, u32)], cap: usize) -> PResult<Vec<u32>> {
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

fn read_runs(data: &[u8], b: &BoxRef) -> PResult<Vec<(u32, u32)>> {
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

fn build_samples(data: &[u8], stbl: &[BoxRef]) -> PResult<Vec<Sample>> {
    // stsz -> sizes
    let stsz = find(stbl, b"stsz").ok_or_else(|| ParseError("no stsz".into()))?;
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
    // stts -> durations
    let stts = find(stbl, b"stts").ok_or_else(|| ParseError("no stts".into()))?;
    let durations = expand_runs(&read_runs(data, stts)?, MAX_SAMPLES)?;
    if durations.len() < n {
        return perr("stts shorter than sample count");
    }
    // ctts -> composition offsets (optional)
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
    // stss -> sync set (optional; absent means all sync)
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
    // chunk offsets: stco / co64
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
    // stsc -> samples per chunk
    let stsc = find(stbl, b"stsc").ok_or_else(|| ParseError("no stsc".into()))?;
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
    // walk chunks in file order, assign offsets + timestamps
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

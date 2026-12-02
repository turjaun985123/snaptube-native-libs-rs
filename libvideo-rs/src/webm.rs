//! Minimal WebM (EBML/Matroska) reader: just enough to feed the existing
//! MP4 remuxer — the WebM counterpart of [`crate::mp4`].
//!
//! It walks the EBML header, `Segment`, `Info` (`TimestampScale`),
//! `Tracks` (first VP9 — or VP8 — video track and first Opus audio track)
//! and every `Cluster`'s `SimpleBlock`/`BlockGroup` payloads, and builds
//! the exact same [`Track`]/[`Sample`] model the MP4 parser produces,
//! including a synthesised MP4 `stsd` for each track:
//!
//! * VP9  → `vp09` sample entry + a minimal valid `vpcC`
//! * VP8  → `vp08` sample entry (VP8-in-MP4 is **non-standard** — there is
//!   no ISO registration for it; some tools accept it, strict MP4 players
//!   may not. It is produced only because the task explicitly allows VP8
//!   WebM inputs, and it is labelled wherever it can surface.)
//! * Opus → `Opus` sample entry + `dOps` (built from the WebM
//!   `CodecPrivate`, which is an `OpusHead`)
//!
//! Anything else (notably Vorbis audio, `A_VORBIS`) is *not* built into a
//! track: it is recorded in [`Mp4File::unsupported_codecs`] so the muxer
//! can reject it with the original's format-error code and a clear
//! message, instead of silently producing a broken MP4.
//!
//! Timestamps: a block's absolute time is
//! `(cluster Timestamp + block timecode) * TimestampScale` nanoseconds.
//! Video samples are normalised to a 90 000 Hz timescale and audio
//! samples to 48 000 Hz (the conventional MP4 timescales for these
//! codecs), so 1 ms timestamps land on exact integers at the usual
//! 1 000 000 ns `TimestampScale`. Sample durations come from
//! `BlockDuration` when present, else from the gap to the next sample on
//! the same track, else from the track's `DefaultDuration`, else from a
//! codec-typical fallback (40 ms video / 20 ms audio).

use crate::mp4::{Mp4File, ParseError, Sample, Track, TrackKind};

type PResult<T> = Result<T, ParseError>;

fn perr<T>(msg: impl Into<String>) -> PResult<T> {
    Err(ParseError(msg.into()))
}

// ---------- EBML element ids ----------
const ID_EBML: u32 = 0x1A45_DFA3;
const ID_SEGMENT: u32 = 0x1853_8067;
const ID_INFO: u32 = 0x1549_A966;
const ID_TIMESTAMP_SCALE: u32 = 0x2AD7_B1;
const ID_TRACKS: u32 = 0x1654_AE6B;
const ID_TRACK_ENTRY: u32 = 0xAE;
const ID_TRACK_NUMBER: u32 = 0xD7;
const ID_TRACK_TYPE: u32 = 0x83;
const ID_CODEC_ID: u32 = 0x86;
const ID_CODEC_PRIVATE: u32 = 0x63A2;
const ID_DEFAULT_DURATION: u32 = 0x23E3_83;
const ID_VIDEO: u32 = 0xE0;
const ID_PIXEL_WIDTH: u32 = 0xB0;
const ID_PIXEL_HEIGHT: u32 = 0xBA;
const ID_AUDIO: u32 = 0xE1;
const ID_SAMPLING_FREQ: u32 = 0xB5;
const ID_CHANNELS: u32 = 0x9F;
const ID_CLUSTER: u32 = 0x1F43_B675;
const ID_TIMESTAMP: u32 = 0xE7;
const ID_SIMPLE_BLOCK: u32 = 0xA3;
const ID_BLOCK_GROUP: u32 = 0xA0;
const ID_BLOCK: u32 = 0xA1;
const ID_BLOCK_DURATION: u32 = 0x9B;

/// `true` for files starting with the EBML header id.
pub fn is_webm(data: &[u8]) -> bool {
    data.len() >= 4 && data[0..4] == [0x1A, 0x45, 0xDF, 0xA3]
}

// ---------- low-level EBML reading ----------

/// One EBML element: content range inside the file.
#[derive(Debug, Clone, Copy)]
struct Elem {
    id: u32,
    content: usize,
    end: usize,
}

/// Read an element id (1–4 bytes, marker bits kept).
fn read_id(data: &[u8], pos: usize) -> PResult<(u32, usize)> {
    if pos >= data.len() {
        return perr("ebml: unexpected eof reading id");
    }
    let first = data[pos];
    if first == 0 {
        return perr("ebml: invalid element id (leading zero byte)");
    }
    let len = (first.leading_zeros() + 1) as usize;
    if len > 4 || pos + len > data.len() {
        return perr("ebml: truncated element id");
    }
    let mut v: u32 = 0;
    for i in 0..len {
        v = (v << 8) | data[pos + i] as u32;
    }
    Ok((v, len))
}

/// Read an element data size (1–8 bytes, marker bit stripped).
/// `None` is the EBML "unknown size" (all data bits set).
fn read_size(data: &[u8], pos: usize) -> PResult<(Option<u64>, usize)> {
    if pos >= data.len() {
        return perr("ebml: unexpected eof reading size");
    }
    let first = data[pos];
    if first == 0 {
        return perr("ebml: invalid element size (leading zero byte)");
    }
    let len = (first.leading_zeros() + 1) as usize;
    if len > 8 || pos + len > data.len() {
        return perr("ebml: truncated element size");
    }
    let mask: u8 = (0xFFu16 >> len) as u8;
    let first_data = first & mask;
    let mut value = first_data as u64;
    let mut all_ones = first_data == mask;
    for i in 1..len {
        let b = data[pos + i];
        value = (value << 8) | b as u64;
        if b != 0xFF {
            all_ones = false;
        }
    }
    Ok((if all_ones { None } else { Some(value) }, len))
}

/// Read a bare EBML variable-length integer (block track numbers and
/// EBML-lacing sizes): returns the value with the marker bit stripped
/// plus the encoded length.
fn read_vint(data: &[u8], pos: usize) -> PResult<(u64, usize)> {
    match read_size(data, pos)? {
        (Some(v), len) => Ok((v, len)),
        (None, _) => perr("ebml: unknown-size vint where a value is required"),
    }
}

/// Iterate the child elements of `[start, end)`. An element with unknown
/// size extends to the parent's end and terminates the iteration (the
/// only such elements in practice are `Segment` and `Cluster`).
fn elements(data: &[u8], start: usize, end: usize) -> PResult<Vec<Elem>> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        let (id, id_len) = read_id(data, pos)?;
        let (size, size_len) = read_size(data, pos + id_len)?;
        let content = pos + id_len + size_len;
        let elem_end = match size {
            Some(s) => {
                let e = content as u64 + s;
                if e > end as u64 {
                    return perr(format!(
                        "ebml: element {:#x} size {} overruns its parent (truncated file?)",
                        id, s
                    ));
                }
                e as usize
            }
            None => end,
        };
        out.push(Elem {
            id,
            content,
            end: elem_end,
        });
        if size.is_none() {
            break;
        }
        pos = elem_end;
    }
    Ok(out)
}

fn find<'a>(elems: &'a [Elem], id: u32) -> Option<&'a Elem> {
    elems.iter().find(|e| e.id == id)
}

fn read_uint(data: &[u8], e: &Elem) -> PResult<u64> {
    let bytes = &data[e.content..e.end];
    if bytes.len() > 8 {
        return perr("ebml: uint element too long");
    }
    let mut v: u64 = 0;
    for b in bytes {
        v = (v << 8) | *b as u64;
    }
    Ok(v)
}

fn read_float(data: &[u8], e: &Elem) -> PResult<f64> {
    let bytes = &data[e.content..e.end];
    match bytes.len() {
        4 => Ok(f32::from_be_bytes(bytes.try_into().unwrap()) as f64),
        8 => Ok(f64::from_be_bytes(bytes.try_into().unwrap())),
        _ => perr("ebml: float element has bad length"),
    }
}

fn read_string(data: &[u8], e: &Elem) -> String {
    String::from_utf8_lossy(&data[e.content..e.end]).into_owned()
}

// ---------- track / sample collection ----------

#[derive(Debug, Clone)]
struct RawTrack {
    number: u64,
    kind: TrackKind,
    codec_id: String,
    codec_private: Vec<u8>,
    default_duration_ns: Option<u64>,
    width: u32,
    height: u32,
    channels: u32,
    sample_rate: f64,
}

#[derive(Debug, Clone)]
struct RawSample {
    track_number: u64,
    offset: u64,
    size: u32,
    /// Absolute time in `TimestampScale` units (cluster + block timecode).
    abs_units: i64,
    sync: bool,
    block_duration_units: Option<u64>,
}

fn parse_track_entry(data: &[u8], entry: &Elem) -> PResult<RawTrack> {
    let children = elements(data, entry.content, entry.end)?;
    let mut t = RawTrack {
        number: 0,
        kind: TrackKind::Other,
        codec_id: String::new(),
        codec_private: Vec::new(),
        default_duration_ns: None,
        width: 0,
        height: 0,
        channels: 0,
        sample_rate: 0.0,
    };
    for c in &children {
        match c.id {
            ID_TRACK_NUMBER => t.number = read_uint(data, c)?,
            ID_TRACK_TYPE => {
                t.kind = match read_uint(data, c)? {
                    1 => TrackKind::Video,
                    2 => TrackKind::Audio,
                    _ => TrackKind::Other,
                }
            }
            ID_CODEC_ID => t.codec_id = read_string(data, c),
            ID_CODEC_PRIVATE => t.codec_private = data[c.content..c.end].to_vec(),
            ID_DEFAULT_DURATION => t.default_duration_ns = Some(read_uint(data, c)?),
            ID_VIDEO => {
                for v in elements(data, c.content, c.end)? {
                    match v.id {
                        ID_PIXEL_WIDTH => t.width = read_uint(data, &v)? as u32,
                        ID_PIXEL_HEIGHT => t.height = read_uint(data, &v)? as u32,
                        _ => {}
                    }
                }
            }
            ID_AUDIO => {
                for a in elements(data, c.content, c.end)? {
                    match a.id {
                        ID_SAMPLING_FREQ => t.sample_rate = read_float(data, &a)?,
                        ID_CHANNELS => t.channels = read_uint(data, &a)? as u32,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(t)
}

/// Split a block payload into `(offset, size)` frames, honouring the
/// lacing bits of `flags`. With no lacing this is the whole payload.
fn block_frames(
    data: &[u8],
    payload_start: usize,
    end: usize,
    flags: u8,
) -> PResult<Vec<(usize, u32)>> {
    let lacing = (flags >> 1) & 0x03;
    if lacing == 0 {
        return Ok(vec![(payload_start, (end - payload_start) as u32)]);
    }
    if payload_start >= end {
        return perr("webm: laced block has no lace header");
    }
    let count = data[payload_start] as usize + 1;
    let mut sizes: Vec<u64> = Vec::with_capacity(count);
    let data_start;
    match lacing {
        1 => {
            // Xiph lacing: count-1 sizes, each a run of 255s + a final byte.
            let mut p = payload_start + 1;
            let mut sum: u64 = 0;
            for _ in 0..count - 1 {
                let mut sz: u64 = 0;
                loop {
                    if p >= end {
                        return perr("webm: truncated Xiph lace header");
                    }
                    let b = data[p];
                    p += 1;
                    sz += b as u64;
                    if b < 255 {
                        break;
                    }
                }
                sizes.push(sz);
                sum += sz;
            }
            let total = (end - p) as u64;
            if sum > total {
                return perr("webm: Xiph lace sizes overrun the block");
            }
            sizes.push(total - sum);
            data_start = p;
        }
        2 => {
            // Fixed-size lacing: the payload divides evenly.
            let total = (end - (payload_start + 1)) as u64;
            if count == 0 || total % count as u64 != 0 {
                return perr("webm: fixed lace size does not divide the block");
            }
            let each = total / count as u64;
            for _ in 0..count {
                sizes.push(each);
            }
            data_start = payload_start + 1;
        }
        _ => {
            // EBML lacing: first size is an unsigned vint, the rest are
            // signed-vint *differences* from the previous size.
            let mut p = payload_start + 1;
            let (first, len) = read_vint(data, p)?;
            p += len;
            sizes.push(first);
            let mut prev = first as i128;
            let mut sum = first;
            for _ in 1..count - 1 {
                let (raw, len) = read_vint(data, p)?;
                p += len;
                let bias = (1i128 << (7 * len - 1)) - 1;
                let cur = prev + (raw as i128 - bias);
                if cur < 0 {
                    return perr("webm: EBML lace size went negative");
                }
                sizes.push(cur as u64);
                sum += cur as u64;
                prev = cur;
            }
            let total = (end - p) as u64;
            if sum > total {
                return perr("webm: EBML lace sizes overrun the block");
            }
            sizes.push(total - sum);
            data_start = p;
        }
    }
    let mut out = Vec::with_capacity(sizes.len());
    let mut off = data_start;
    for sz in sizes {
        if off as u64 + sz > end as u64 {
            return perr("webm: laced frame overruns the block");
        }
        out.push((off, sz as u32));
        off += sz as usize;
    }
    Ok(out)
}

/// Parse one `Block`/`SimpleBlock` element into raw samples.
fn parse_block(
    data: &[u8],
    e: &Elem,
    cluster_ts: i64,
    block_duration_units: Option<u64>,
    out: &mut Vec<RawSample>,
) -> PResult<()> {
    let (track_number, vint_len) = read_vint(data, e.content)?;
    let hdr = e.content + vint_len;
    if hdr + 3 > e.end {
        return perr("webm: truncated block header");
    }
    let timecode = i16::from_be_bytes(data[hdr..hdr + 2].try_into().unwrap()) as i64;
    let flags = data[hdr + 2];
    let sync = flags & 0x80 != 0;
    let frames = block_frames(data, hdr + 3, e.end, flags)?;
    for (offset, size) in frames {
        out.push(RawSample {
            track_number,
            offset: offset as u64,
            size,
            abs_units: cluster_ts + timecode,
            sync,
            block_duration_units,
        });
    }
    Ok(())
}

fn parse_cluster(data: &[u8], cluster: &Elem, out: &mut Vec<RawSample>) -> PResult<()> {
    let children = elements(data, cluster.content, cluster.end)?;
    // The cluster Timestamp conventionally comes first, but find it in a
    // separate pass so block order in the file cannot break the maths.
    let mut cluster_ts: i64 = 0;
    for c in &children {
        if c.id == ID_TIMESTAMP {
            cluster_ts = read_uint(data, c)? as i64;
        }
    }
    for c in &children {
        match c.id {
            ID_SIMPLE_BLOCK => parse_block(data, c, cluster_ts, None, out)?,
            ID_BLOCK_GROUP => {
                let parts = elements(data, c.content, c.end)?;
                let mut duration = None;
                for p in &parts {
                    if p.id == ID_BLOCK_DURATION {
                        duration = Some(read_uint(data, p)?);
                    }
                }
                for p in &parts {
                    if p.id == ID_BLOCK {
                        parse_block(data, p, cluster_ts, duration, out)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------- MP4 box synthesis (stsd / hdlr / media header) ----------

fn bx(typ: &[u8; 4], content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 8);
    out.extend_from_slice(&((content.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(content);
    out
}

fn full_box(typ: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(body.len() + 4);
    c.push(version);
    c.extend_from_slice(&(flags & 0xFF_FFFF).to_be_bytes()[1..]);
    c.extend_from_slice(body);
    bx(typ, &c)
}

fn make_stsd(entry_type: &[u8; 4], entry_body: &[u8]) -> Vec<u8> {
    let entry = bx(entry_type, entry_body);
    let mut content = Vec::with_capacity(entry.len() + 8);
    content.extend_from_slice(&[0, 0, 0, 0]); // version/flags
    content.extend_from_slice(&1u32.to_be_bytes()); // entry count
    content.extend_from_slice(&entry);
    bx(b"stsd", &content)
}

fn make_hdlr(kind: TrackKind) -> Vec<u8> {
    let (handler, name): (&[u8; 4], &[u8]) = match kind {
        TrackKind::Audio => (b"soun", b"SoundHandler"),
        _ => (b"vide", b"VideoHandler"),
    };
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    body.extend_from_slice(handler);
    body.extend_from_slice(&[0; 12]); // reserved
    body.extend_from_slice(name);
    body.push(0);
    full_box(b"hdlr", 0, 0, &body)
}

fn make_media_header(kind: TrackKind) -> Vec<u8> {
    match kind {
        TrackKind::Audio => full_box(b"smhd", 0, 0, &[0, 0, 0, 0]),
        _ => full_box(b"vmhd", 0, 1, &[0, 0, 0, 0, 0, 0, 0, 0]),
    }
}

/// The shared head of a visual sample entry (78 bytes before child boxes).
fn visual_entry_head(width: u32, height: u32) -> Vec<u8> {
    let mut e = Vec::with_capacity(78);
    e.extend_from_slice(&[0; 6]); // reserved
    e.extend_from_slice(&1u16.to_be_bytes()); // data reference index
    e.extend_from_slice(&[0; 16]); // pre_defined / reserved
    e.extend_from_slice(&(width.min(u16::MAX as u32) as u16).to_be_bytes());
    e.extend_from_slice(&(height.min(u16::MAX as u32) as u16).to_be_bytes());
    e.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // horiz resolution 72dpi
    e.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // vert resolution
    e.extend_from_slice(&0u32.to_be_bytes()); // reserved
    e.extend_from_slice(&1u16.to_be_bytes()); // frame count
    e.extend_from_slice(&[0; 32]); // compressor name (length-prefixed, empty)
    e.extend_from_slice(&0x0018u16.to_be_bytes()); // depth 24
    e.extend_from_slice(&0xFFFFu16.to_be_bytes()); // pre_defined = -1
    e
}

/// Parse the VP9 `CodecPrivate` field sequence
/// (`(id u8, len u8, value)` triples; ids per the WebM VP9 mapping:
/// 1 profile, 2 level, 3 bit depth, 4 chroma subsampling,
/// 6 colour primaries, 7 transfer characteristics, 8 matrix, 9 full range).
/// Returns `None` when the bytes do not parse cleanly end-to-end.
fn vp9_codec_private(cp: &[u8]) -> Option<std::collections::HashMap<u8, u8>> {
    let mut map = std::collections::HashMap::new();
    let mut p = 0usize;
    while p < cp.len() {
        if p + 2 > cp.len() {
            return None;
        }
        let (id, len) = (cp[p], cp[p + 1] as usize);
        p += 2;
        if len != 1 || p + len > cp.len() {
            return None;
        }
        map.insert(id, cp[p]);
        p += len;
    }
    Some(map)
}

fn vp9_stsd(t: &RawTrack) -> Vec<u8> {
    let fields = vp9_codec_private(&t.codec_private);
    let get = |id: u8, default: u8| -> u8 {
        fields
            .as_ref()
            .and_then(|m| m.get(&id).copied())
            .unwrap_or(default)
    };
    let profile = get(1, 0);
    let level = get(2, 10);
    let bit_depth = get(3, 8);
    let chroma = get(4, 1); // 4:2:0
    let primaries = get(6, 1); // BT.709
    let transfer = get(7, 13); // SRGB
    let matrix = get(8, 6); // BT.601
    let full_range = get(9, 0) & 1;
    // vpcC (ISO/IEC 14496-15 VP9-in-MP4): full box, then profile, level,
    // bitDepth(4)|chromaSubsampling(3)|videoFullRangeFlag(1),
    // colourPrimaries, transferCharacteristics, matrixCoefficients,
    // codecInitializationDataSize (= 0: no extra init data for VP9).
    let mut vpc_body = Vec::with_capacity(8);
    vpc_body.push(profile);
    vpc_body.push(level);
    vpc_body.push(((bit_depth & 0x0F) << 4) | ((chroma & 0x07) << 1) | full_range);
    vpc_body.push(primaries);
    vpc_body.push(transfer);
    vpc_body.push(matrix);
    vpc_body.extend_from_slice(&0u16.to_be_bytes());
    let vpc = full_box(b"vpcC", 0, 0, &vpc_body);
    let mut entry = visual_entry_head(t.width, t.height);
    entry.extend_from_slice(&vpc);
    make_stsd(b"vp09", &entry)
}

fn vp8_stsd(t: &RawTrack) -> Vec<u8> {
    // NOTE: `vp08` has no ISO registration — VP8-in-MP4 is non-standard.
    // The entry is a bare visual sample entry with no config box (VP8
    // frames are self-describing), matching what FFmpeg's mov muxer
    // emits for VP8. Strict MP4 players may refuse it; see the README.
    let entry = visual_entry_head(t.width, t.height);
    make_stsd(b"vp08", &entry)
}

fn opus_stsd(t: &RawTrack) -> Vec<u8> {
    // WebM CodecPrivate for Opus is an OpusHead (RFC 7845 §5.1):
    // magic(8) version(1) channels(1) pre-skip u16le, input rate u32le,
    // output gain i16le, mapping family(1), then the mapping table when
    // family != 0 (not copied: dOps family-0 form is written instead and
    // multi-channel mapping tables are out of scope for this remuxer).
    let cp = &t.codec_private;
    let (channels, preskip, rate, gain) = if cp.len() >= 19 && &cp[0..8] == b"OpusHead" {
        (
            cp[9],
            u16::from_le_bytes(cp[10..12].try_into().unwrap()),
            u32::from_le_bytes(cp[12..16].try_into().unwrap()),
            i16::from_le_bytes(cp[16..18].try_into().unwrap()),
        )
    } else {
        let ch = if t.channels == 0 {
            2
        } else {
            t.channels.min(u8::MAX as u32) as u8
        };
        let r = if t.sample_rate > 0.0 {
            t.sample_rate as u32
        } else {
            48_000
        };
        (ch, 0, r, 0)
    };
    let sample_rate = if rate == 0 { 48_000 } else { rate };
    // dOps (Opus-in-MP4, ISO/IEC 14496-15 / RFC 7845 §10 style):
    // version(1) output channels(1) pre-skip u16be, input rate u32be,
    // output gain i16be, channel mapping family(1) = 0.
    let mut dops_body = Vec::with_capacity(11);
    dops_body.push(0); // version
    dops_body.push(channels);
    dops_body.extend_from_slice(&preskip.to_be_bytes());
    dops_body.extend_from_slice(&sample_rate.to_be_bytes());
    dops_body.extend_from_slice(&gain.to_be_bytes());
    dops_body.push(0); // mapping family 0
    let dops = bx(b"dOps", &dops_body);
    // OpusSampleEntry: audio sample entry head + dOps child.
    let mut entry = Vec::with_capacity(36 + dops.len());
    entry.extend_from_slice(&[0; 6]); // reserved
    entry.extend_from_slice(&1u16.to_be_bytes()); // data reference index
    entry.extend_from_slice(&[0; 8]); // reserved
    entry.extend_from_slice(&(channels as u16).to_be_bytes());
    entry.extend_from_slice(&16u16.to_be_bytes()); // sample size
    entry.extend_from_slice(&0u16.to_be_bytes()); // pre_defined
    entry.extend_from_slice(&0u16.to_be_bytes()); // reserved
    entry.extend_from_slice(&(sample_rate << 16).to_be_bytes()); // 16.16 rate
    entry.extend_from_slice(&dops);
    make_stsd(b"Opus", &entry)
}

// ---------- timestamp conversion ----------

/// Convert `TimestampScale`-unit counts to `timescale` units,
/// rounding to nearest (ties away from zero).
fn convert_units(units: i64, scale_ns: u64, timescale: u32) -> i64 {
    let num = (units as i128) * (scale_ns as i128) * (timescale as i128);
    let den: i128 = 1_000_000_000;
    let q = if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    };
    q.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Convert a nanosecond duration to `timescale` units (rounded, min 1
/// handled by the caller where it matters).
fn convert_ns(ns: u64, timescale: u32) -> u64 {
    let v = (ns as u128) * (timescale as u128);
    ((v + 500_000_000) / 1_000_000_000) as u64
}

fn build_track(t: &RawTrack, raw: &[RawSample], scale_ns: u64) -> Track {
    let (timescale, codec, stsd_box): (u32, String, Vec<u8>) = match t.codec_id.as_str() {
        "V_VP9" => (90_000, "vp09".to_string(), vp9_stsd(t)),
        "V_VP8" => (90_000, "vp08".to_string(), vp8_stsd(t)),
        _ => (48_000, "Opus".to_string(), opus_stsd(t)),
    };
    let fallback_duration: u32 = match t.default_duration_ns {
        Some(ns) => convert_ns(ns, timescale).max(1) as u32,
        None => {
            if t.kind == TrackKind::Audio {
                960 // 20 ms at 48 kHz
            } else {
                3600 // 40 ms at 90 kHz
            }
        }
    };
    let dts_list: Vec<i64> = raw
        .iter()
        .map(|s| convert_units(s.abs_units, scale_ns, timescale))
        .collect();
    let mut samples: Vec<Sample> = Vec::with_capacity(raw.len());
    let mut prev_duration: u32 = fallback_duration;
    for (i, s) in raw.iter().enumerate() {
        let duration: u32 = if let Some(bd) = s.block_duration_units {
            let d = convert_units(bd as i64, scale_ns, timescale);
            if d > 0 {
                d as u32
            } else {
                prev_duration
            }
        } else if i + 1 < raw.len() {
            let gap = dts_list[i + 1] - dts_list[i];
            if gap > 0 && gap <= u32::MAX as i64 {
                gap as u32
            } else {
                // Same-timestamp neighbours (laced frames): fall back to
                // the track default rather than emitting a zero duration.
                fallback_duration
            }
        } else {
            prev_duration
        };
        prev_duration = duration;
        samples.push(Sample {
            offset: s.offset,
            size: s.size,
            dts: dts_list[i],
            cts_offset: 0,
            duration,
            // Audio frames are all sync samples; video uses the block
            // keyframe flag.
            sync: t.kind == TrackKind::Audio || s.sync,
        });
    }
    let duration_units = samples.iter().map(|s| s.duration as u64).sum();
    Track {
        kind: t.kind,
        track_id: t.number as u32,
        timescale,
        duration_units,
        language: 0x55C4, // 'und', as in the MP4 fixtures
        width_fixed: if t.kind == TrackKind::Video {
            t.width << 16
        } else {
            0
        },
        height_fixed: if t.kind == TrackKind::Video {
            t.height << 16
        } else {
            0
        },
        stsd_box,
        hdlr_box: make_hdlr(t.kind),
        media_header_box: make_media_header(t.kind),
        codec,
        samples,
    }
}

// ---------- top-level parse ----------

/// Parse a complete WebM file held in memory into the shared
/// [`Mp4File`]/[`Track`]/[`Sample`] model. Only the selected tracks
/// (first VP9/VP8 video, first Opus audio) become [`Track`]s; other
/// audio/video codecs are listed in `unsupported_codecs`.
pub fn parse(data: &[u8]) -> PResult<Mp4File> {
    if !is_webm(data) {
        return perr("webm: missing EBML header magic");
    }
    let top = elements(data, 0, data.len())?;
    if top.first().map(|e| e.id) != Some(ID_EBML) {
        return perr("webm: first element is not the EBML header");
    }
    let segment = find(&top, ID_SEGMENT).ok_or_else(|| ParseError("webm: no Segment".into()))?;
    let seg_children = elements(data, segment.content, segment.end)?;

    let mut scale_ns: u64 = 1_000_000; // EBML default TimestampScale
    let mut raw_tracks: Vec<RawTrack> = Vec::new();
    let mut clusters: Vec<Elem> = Vec::new();
    for c in &seg_children {
        match c.id {
            ID_INFO => {
                for i in elements(data, c.content, c.end)? {
                    if i.id == ID_TIMESTAMP_SCALE {
                        scale_ns = read_uint(data, &i)?;
                        if scale_ns == 0 {
                            return perr("webm: TimestampScale is zero");
                        }
                    }
                }
            }
            ID_TRACKS => {
                for e in elements(data, c.content, c.end)? {
                    if e.id == ID_TRACK_ENTRY {
                        raw_tracks.push(parse_track_entry(data, &e)?);
                    }
                }
            }
            ID_CLUSTER => clusters.push(*c),
            _ => {}
        }
    }
    if raw_tracks.is_empty() {
        return perr("webm: no tracks in Segment");
    }

    let mut raw_samples: Vec<RawSample> = Vec::new();
    for c in &clusters {
        parse_cluster(data, c, &mut raw_samples)?;
    }

    // Track selection: first VP9 video, else first VP8 video; first Opus
    // audio. Everything else audio/video is reported as unsupported.
    let video_sel = raw_tracks
        .iter()
        .filter(|t| t.kind == TrackKind::Video && t.codec_id == "V_VP9")
        .chain(
            raw_tracks
                .iter()
                .filter(|t| t.kind == TrackKind::Video && t.codec_id == "V_VP8"),
        )
        .next();
    let audio_sel = raw_tracks
        .iter()
        .find(|t| t.kind == TrackKind::Audio && t.codec_id == "A_OPUS");

    let mut unsupported: Vec<(TrackKind, String)> = Vec::new();
    for t in &raw_tracks {
        let supported = match t.kind {
            TrackKind::Video => t.codec_id == "V_VP9" || t.codec_id == "V_VP8",
            TrackKind::Audio => t.codec_id == "A_OPUS",
            TrackKind::Other => true,
        };
        if !supported {
            unsupported.push((t.kind, t.codec_id.clone()));
        }
    }

    let mut tracks: Vec<Track> = Vec::new();
    for sel in [video_sel, audio_sel].into_iter().flatten() {
        let samples: Vec<RawSample> = raw_samples
            .iter()
            .filter(|s| s.track_number == sel.number)
            .cloned()
            .collect();
        tracks.push(build_track(sel, &samples, scale_ns));
    }

    Ok(Mp4File {
        ftyp_box: None,
        tracks,
        unsupported_codecs: unsupported,
    })
}

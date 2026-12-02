//! The `M4ANativeLib` DASH helpers:
//! `isDashFormat(Ljava/lang/String;)Z` and
//! `convertDASH2MPEG(Ljava/lang/String;Ljava/lang/String;)J`, which in
//! the original dispatch to `DASH2MPEG::isDashFormat(const char*)` and
//! `DASH2MPEG::convert(const char*, const char*)`.
//!
//! The original's `convert` works by combining the `mdat` payloads of a
//! fragmented MP4 (its log strings include
//! `[combineMdat] stco_entry_count > total_moofs (%d, %d)`,
//! `[combineMdat] mdat not readed` and `[combineMdat] copy_data failed!`).
//! This port performs the equivalent operation in the open: it extracts
//! every sample described by the `moof`/`traf` (`tfhd`/`tfdt`/`trun`)
//! tables, then writes a plain, non-fragmented MP4 carrying the same
//! `stsd` and sample bytes.
//!
//! The original's `jlong` return semantics **were recovered
//! 2026-12-02** (Ghidra decompile of `DASH2MPEG::convert` @ ELF
//! `0x7d068`, cross-checked against the AArch64 disassembly; the JNI
//! wrapper @ ELF `0x809b4` sign-extends the `int` result via
//! `sxtw x0, w0`): **`0` on success, a negative code on failure** —
//! see [`DashConvertResult`]. This port's [`convert_dash_to_mpeg`]
//! keeps its own Rust-idiomatic contract (sample count on success,
//! typed [`Error`] on failure); the recovered native mapping is
//! exposed as [`DashConvertResult`] for anyone bridging to the
//! original's contract.

use std::path::Path;

use crate::error::{CvtResult, Error};
use crate::mp4::{find, iter_boxes, moov_first_track, starts_with_ftyp, BoxRef};

/// True when the file is DASH, by the original's exact definition.
/// `DASH2MPEG::isDashFormat` (ELF `0x7cfa0`; decompiled in the REA
/// audit of `libmp3cvt.so`) opens the file, seeks to offset 8, reads
/// 4 bytes and returns `strcasecmp(bytes, "dash") == 0` — i.e. the
/// `ftyp` **major brand** (bytes 8..12) equals `dash`,
/// case-insensitively. It never looks for a `moof` box, and never
/// checks that bytes 4..8 say `ftyp`. (An earlier revision of this
/// port used a "top-level `moof` present" definition; that was an
/// assumption and it was wrong in both directions.)
pub fn is_dash_format(data: &[u8]) -> bool {
    data.len() >= 12 && data[8..12].eq_ignore_ascii_case(b"dash")
}

/// Path form of [`is_dash_format`], mirroring the JNI signature
/// (a single path string in, `boolean` out; unreadable files are false).
pub fn is_dash_format_path(path: &Path) -> bool {
    match std::fs::read(path) {
        Ok(data) => is_dash_format(&data),
        Err(_) => false,
    }
}

/// The recovered return-value contract of the original's
/// `DASH2MPEG::convert(const char*, const char*)` (ELF `0x7d068`,
/// 1060 bytes), whose `int` result the JNI wrapper
/// `convertDASH2MPEG` (ELF `0x809b4`) sign-extends to the Java
/// `long`.
///
/// Evidence (Ghidra 12.2 decompile, 2026-12-02, verified against the
/// AArch64 disassembly — the result is accumulated in `w22` and
/// returned at ELF `0x7d240`): the function opens the **destination**
/// first with `fopen(dst, "wb")`, then the **source** with
/// `fopen(src, "rb")`, and each failure path below sets exactly one
/// code. **`0` is the only success value** — the original does not
/// return a sample or byte count. Code `-1` is never produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum DashConvertResult {
    /// Conversion completed: the combined file was written,
    /// including the trailing moov/sample-table rebuild.
    Success = 0,
    /// `fopen(src, "rb")` failed (the source is opened second,
    /// after the destination).
    SourceOpenFailed = -2,
    /// `fopen(dst, "wb")` failed (the destination is opened first).
    DestinationOpenFailed = -3,
    /// `mp4ff_open_read` on the source returned NULL.
    Mp4ffOpenFailed = -4,
    /// `GetAACTrack` returned a negative track index: the source
    /// has no AAC track.
    NoAacTrack = -5,
    /// The `ftyp` stage failed: `parseBox` returned NULL, the
    /// `__dynamic_cast` to `FtypBox` failed, or the `FtypBox`
    /// virtual write to the destination (vtable slot `+0x18`,
    /// after `setData(box, "isom", 0x200)`) returned an even /
    /// false result.
    FtypBoxFailed = -6,
    /// Writing the placeholder `free` box header (size + type via
    /// `write_int32` / `write_data`) to the destination failed.
    FreeBoxWriteFailed = -7,
    /// A `combineMdat` validation/copy failure, each with its own
    /// log line in the binary: the parsed flag at `mp4ff + 0x50`
    /// was not 1 (`[combineMdat] mdat not readed`),
    /// `stco_entry_count > total_moofs`
    /// (`[combineMdat] stco_entry_count > total_moofs (%d, %d)`),
    /// or a `copy_data` chunk copy returned false
    /// (`[combineMdat] copy_data failed!`).
    CombineMdatFailed = -8,
    /// The final stage failed: the file-static helper at ELF
    /// `0x7d48c` — which re-parses the `moov`, drops a child box,
    /// refills the `stts`/`stsc`/`stsz`/`stco` tables from the
    /// track (`SttsBox::setData` etc.) and saves the box tree to
    /// the destination — returned an even / false result.
    WriteMoovFailed = -9,
}

impl DashConvertResult {
    /// Every code the original can produce (success first, then
    /// the failure stages in pipeline order).
    pub const ALL: [DashConvertResult; 9] = [
        DashConvertResult::Success,
        DashConvertResult::SourceOpenFailed,
        DashConvertResult::DestinationOpenFailed,
        DashConvertResult::Mp4ffOpenFailed,
        DashConvertResult::NoAacTrack,
        DashConvertResult::FtypBoxFailed,
        DashConvertResult::FreeBoxWriteFailed,
        DashConvertResult::CombineMdatFailed,
        DashConvertResult::WriteMoovFailed,
    ];

    /// The native `int` code (sign-extended to `jlong` by the JNI
    /// wrapper).
    pub fn code(self) -> i32 {
        self as i32
    }

    /// Decode a value returned by the original's
    /// `convertDASH2MPEG` JNI method. `None` for any value the
    /// original never produces — including `-1` and all positive
    /// values.
    pub fn from_code(code: i64) -> Option<DashConvertResult> {
        match code {
            0 => Some(DashConvertResult::Success),
            -2 => Some(DashConvertResult::SourceOpenFailed),
            -3 => Some(DashConvertResult::DestinationOpenFailed),
            -4 => Some(DashConvertResult::Mp4ffOpenFailed),
            -5 => Some(DashConvertResult::NoAacTrack),
            -6 => Some(DashConvertResult::FtypBoxFailed),
            -7 => Some(DashConvertResult::FreeBoxWriteFailed),
            -8 => Some(DashConvertResult::CombineMdatFailed),
            -9 => Some(DashConvertResult::WriteMoovFailed),
            _ => None,
        }
    }

    /// True only for [`DashConvertResult::Success`] (code `0`).
    pub fn is_success(self) -> bool {
        matches!(self, DashConvertResult::Success)
    }
}

#[derive(Debug, Clone, Copy)]
struct FragSample {
    size: u32,
    duration: u32,
}

/// Extract `(offset, size, duration)` for every sample in a fragmented
/// MP4. Sample payloads are taken to lie, in `trun` order, inside the
/// `mdat` box that follows each `moof` — the layout DASH segment
/// writers (and the original's `combineMdat`) assume.
fn extract_fragment_samples(data: &[u8]) -> CvtResult<Vec<(u64, u32, u32)>> {
    let top = iter_boxes(data, 0, data.len())?;
    // trex defaults (from moov/mvex/trex), if present.
    let (mut def_duration, mut def_size) = (0u32, 0u32);
    if let Some(moov) = find(&top, b"moov") {
        if let Ok(moov_boxes) = iter_boxes(data, moov.content, moov.end) {
            if let Some(mvex) = find(&moov_boxes, b"mvex") {
                if let Ok(mvex_boxes) = iter_boxes(data, mvex.content, mvex.end) {
                    if let Some(trex) = find(&mvex_boxes, b"trex") {
                        // full box(4) track_ID(4) desc_idx(4) duration(4) size(4) flags(4)
                        let c = trex.content;
                        if c + 24 <= trex.end {
                            def_duration =
                                u32::from_be_bytes(data[c + 12..c + 16].try_into().unwrap());
                            def_size =
                                u32::from_be_bytes(data[c + 16..c + 20].try_into().unwrap());
                        }
                    }
                }
            }
        }
    }
    let mut out: Vec<(u64, u32, u32)> = Vec::new();
    let mut pending: Vec<FragSample> = Vec::new();
    for b in &top {
        if &b.typ == b"moof" {
            pending.extend(parse_moof(data, b, def_duration, def_size)?);
        } else if &b.typ == b"mdat" {
            let mut pos = b.content as u64;
            for s in pending.drain(..) {
                if pos + s.size as u64 > b.end as u64 {
                    return Err(Error::Parse("fragment samples exceed mdat".into()));
                }
                out.push((pos, s.size, s.duration));
                pos += s.size as u64;
            }
        }
    }
    if !pending.is_empty() {
        return Err(Error::Parse("moof without following mdat".into()));
    }
    if out.is_empty() {
        return Err(Error::Parse("no fragment samples found".into()));
    }
    Ok(out)
}

fn parse_moof(
    data: &[u8],
    moof: &BoxRef,
    def_duration: u32,
    def_size: u32,
) -> CvtResult<Vec<FragSample>> {
    let boxes = iter_boxes(data, moof.content, moof.end)?;
    let mut samples = Vec::new();
    for traf in boxes.iter().filter(|b| &b.typ == b"traf") {
        let tboxes = iter_boxes(data, traf.content, traf.end)?;
        let mut tfhd_duration = def_duration;
        let mut tfhd_size = def_size;
        if let Some(tfhd) = find(&tboxes, b"tfhd") {
            let c = tfhd.content;
            if c + 4 <= tfhd.end {
                let flags = u32::from_be_bytes([0, data[c + 1], data[c + 2], data[c + 3]]);
                let mut p = c + 4 + 4; // version/flags + track_ID
                if flags & 0x000001 != 0 {
                    p += 8; // base_data_offset
                }
                if flags & 0x000002 != 0 {
                    p += 4; // sample_description_index
                }
                if flags & 0x000008 != 0 {
                    if p + 4 <= tfhd.end {
                        tfhd_duration =
                            u32::from_be_bytes(data[p..p + 4].try_into().unwrap());
                    }
                    p += 4;
                }
                if flags & 0x000010 != 0 && p + 4 <= tfhd.end {
                    tfhd_size = u32::from_be_bytes(data[p..p + 4].try_into().unwrap());
                }
            }
        }
        for trun in tboxes.iter().filter(|b| &b.typ == b"trun") {
            let c = trun.content;
            if c + 8 > trun.end {
                return Err(Error::Parse("truncated trun".into()));
            }
            let flags = u32::from_be_bytes([0, data[c + 1], data[c + 2], data[c + 3]]);
            let count = u32::from_be_bytes(data[c + 4..c + 8].try_into().unwrap()) as usize;
            if count > 10_000_000 {
                return Err(Error::Parse("trun sample count too large".into()));
            }
            let mut p = c + 8;
            if flags & 0x000001 != 0 {
                p += 4; // data_offset
            }
            if flags & 0x000004 != 0 {
                p += 4; // first_sample_flags
            }
            let has_dur = flags & 0x000100 != 0;
            let has_size = flags & 0x000200 != 0;
            let has_flags = flags & 0x000400 != 0;
            let has_cto = flags & 0x000800 != 0;
            let stride = (if has_dur { 4 } else { 0 })
                + (if has_size { 4 } else { 0 })
                + (if has_flags { 4 } else { 0 })
                + (if has_cto { 4 } else { 0 });
            if stride == 0 {
                // All values come from defaults.
                for _ in 0..count {
                    samples.push(FragSample {
                        size: tfhd_size,
                        duration: tfhd_duration,
                    });
                }
                continue;
            }
            for i in 0..count {
                let at = p + i * stride;
                if at + stride > trun.end {
                    return Err(Error::Parse("truncated trun entries".into()));
                }
                let mut q = at;
                let mut duration = tfhd_duration;
                let mut size = tfhd_size;
                if has_dur {
                    duration = u32::from_be_bytes(data[q..q + 4].try_into().unwrap());
                    q += 4;
                }
                if has_size {
                    size = u32::from_be_bytes(data[q..q + 4].try_into().unwrap());
                }
                samples.push(FragSample { size, duration });
            }
        }
    }
    Ok(samples)
}

// ---------- plain-MP4 writer (single audio track) ----------

fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 8);
    v.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

fn full_bx(typ: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 4);
    body.push(version);
    body.extend_from_slice(&(flags & 0x00ff_ffff).to_be_bytes()[1..]);
    body.extend_from_slice(payload);
    bx(typ, &body)
}

fn u32b(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// Combine a fragmented MP4's samples into a plain MP4 at `dst`.
/// Returns the number of samples written. (This is the port's own
/// contract; the original returns [`DashConvertResult`] codes —
/// `0` on success, negative on failure — instead of a count.)
pub fn convert_dash_to_mpeg(src: &Path, dst: &Path) -> CvtResult<i64> {
    let data = std::fs::read(src).map_err(|e| Error::Io(format!("{}: {e}", src.display())))?;
    if !starts_with_ftyp(&data) {
        return Err(Error::NotMp4);
    }
    if !is_dash_format(&data) {
        return Err(Error::Parse(
            "not a DASH file: ftyp major brand is not \"dash\"".into(),
        ));
    }
    let (stsd_box, timescale, _codec) = moov_first_track(&data)?;
    let samples = extract_fragment_samples(&data)?;
    let ftyp = bx(
        b"ftyp",
        b"isom\0\0\0\0isomiso2mp41",
    );
    // mdat payload = all sample bytes concatenated, in order.
    let payload_len: u64 = samples.iter().map(|(_, s, _)| *s as u64).sum();
    let mdat_header = 8u64;
    let chunk_offset = ftyp.len() as u64 + mdat_header;
    // --- build moov ---
    let total_duration: u64 = samples.iter().map(|(_, _, d)| *d as u64).sum();
    let mvhd = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(0)); // creation
        p.extend_from_slice(&u32b(0)); // modification
        p.extend_from_slice(&u32b(1000)); // movie timescale
        p.extend_from_slice(&u32b(((total_duration * 1000) / timescale.max(1) as u64) as u32));
        p.extend_from_slice(&u32b(0x0001_0000)); // rate
        p.extend_from_slice(&[0x01, 0x00]); // volume
        p.extend_from_slice(&[0, 0]); // reserved
        p.extend_from_slice(&[0; 8]); // reserved
        for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
            p.extend_from_slice(&u32b(m));
        }
        p.extend_from_slice(&[0; 24]); // pre_defined
        p.extend_from_slice(&u32b(2)); // next_track_ID
        full_bx(b"mvhd", 0, 0, &p)
    };
    // stts: run-length encode durations.
    let stts = {
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for (_, _, d) in &samples {
            match runs.last_mut() {
                Some((n, v)) if *v == *d => *n += 1,
                _ => runs.push((1, *d)),
            }
        }
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(runs.len() as u32));
        for (n, v) in runs {
            p.extend_from_slice(&u32b(n));
            p.extend_from_slice(&u32b(v));
        }
        full_bx(b"stts", 0, 0, &p)
    };
    let stsc = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(1));
        p.extend_from_slice(&u32b(1));
        p.extend_from_slice(&u32b(samples.len() as u32));
        p.extend_from_slice(&u32b(1));
        full_bx(b"stsc", 0, 0, &p)
    };
    let stsz = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(0));
        p.extend_from_slice(&u32b(samples.len() as u32));
        for (_, s, _) in &samples {
            p.extend_from_slice(&u32b(*s));
        }
        full_bx(b"stsz", 0, 0, &p)
    };
    let stco = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(1));
        p.extend_from_slice(&u32b(chunk_offset as u32));
        full_bx(b"stco", 0, 0, &p)
    };
    let stbl = bx(b"stbl", &[stsd_box.clone(), stts, stsc, stsz, stco].concat());
    let smhd = full_bx(b"smhd", 0, 0, &[0, 0, 0, 0]);
    let dref = {
        let url = full_bx(b"url ", 0, 1, &[]);
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(1));
        p.extend_from_slice(&url);
        full_bx(b"dref", 0, 0, &p)
    };
    let dinf = bx(b"dinf", &dref);
    let minf = bx(b"minf", &[smhd, dinf, stbl].concat());
    let hdlr = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(0)); // pre_defined
        p.extend_from_slice(b"soun");
        p.extend_from_slice(&[0; 12]);
        p.extend_from_slice(b"SoundHandle\0");
        full_bx(b"hdlr", 0, 0, &p)
    };
    let mdhd = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(0));
        p.extend_from_slice(&u32b(0));
        p.extend_from_slice(&u32b(timescale));
        p.extend_from_slice(&u32b(total_duration as u32));
        p.extend_from_slice(&[0x55, 0xc4]); // 'und' language
        p.extend_from_slice(&[0, 0]);
        full_bx(b"mdhd", 0, 0, &p)
    };
    let mdia = bx(b"mdia", &[mdhd, hdlr, minf].concat());
    let tkhd = {
        let mut p = Vec::new();
        p.extend_from_slice(&u32b(0));
        p.extend_from_slice(&u32b(0));
        p.extend_from_slice(&u32b(1)); // track_ID
        p.extend_from_slice(&u32b(0)); // reserved
        p.extend_from_slice(&u32b(((total_duration * 1000) / timescale.max(1) as u64) as u32));
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&[0; 2]); // layer
        p.extend_from_slice(&[0; 2]); // alternate_group
        p.extend_from_slice(&[0x01, 0x00]); // volume (audio)
        p.extend_from_slice(&[0; 2]);
        for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
            p.extend_from_slice(&u32b(m));
        }
        p.extend_from_slice(&u32b(0)); // width
        p.extend_from_slice(&u32b(0)); // height
        full_bx(b"tkhd", 0, 7, &p)
    };
    let trak = bx(b"trak", &[tkhd, mdia].concat());
    let moov = bx(b"moov", &[mvhd, trak].concat());
    // --- write out ---
    let mut out = Vec::with_capacity(ftyp.len() + 8 + payload_len as usize + moov.len());
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&((payload_len + 8) as u32).to_be_bytes());
    out.extend_from_slice(b"mdat");
    for (off, size, _) in &samples {
        let start = *off as usize;
        out.extend_from_slice(&data[start..start + *size as usize]);
    }
    out.extend_from_slice(&moov);
    std::fs::write(dst, &out).map_err(|e| Error::Io(format!("{}: {e}", dst.display())))?;
    Ok(samples.len() as i64)
}

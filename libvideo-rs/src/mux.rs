//! The remuxer itself — a line-for-line port of the recovered `combvideo`
//! algorithm (see the reverse-engineering report):
//!
//! 1. open video input, find its info; open audio input, find its info
//! 2. create the output context (format guessed from the output name: MP4)
//! 3. new stream for the **first video** stream + first **audio** stream,
//!    codec context copied verbatim (here: the `stsd` entry)
//! 4. write header, then the interleave loop: `av_compare_ts` picks the
//!    earlier packet, timestamps are rescaled, `av_interleaved_write_frame`
//!    writes it; every 100 video packets the progress callback fires
//! 5. write trailer (`moov`), clean up, return the stage's code on failure
//!
//! Stream copy only — no decode, no encode, exactly like the original.

use std::fs::File;
use std::io::{Seek, Write};
use std::path::Path;

use crate::error::{codes, CombResult, Error};
use crate::mp4::{self, Mp4File, Sample, Track, TrackKind};
use crate::rescale::{compare_ts, rescale_q_rnd};
use crate::webm;

/// Parse an input file in whichever container it actually is: WebM
/// (EBML magic) goes through the WebM reader, everything else through
/// the MP4 reader. Both produce the same track/sample model, so the
/// interleave loop and MP4 writer below are container-agnostic.
fn parse_input(data: &[u8]) -> Result<Mp4File, mp4::ParseError> {
    if webm::is_webm(data) {
        webm::parse(data)
    } else {
        mp4::parse(data)
    }
}

/// The "no usable track" error for one input, naming an unsupported
/// codec when the container had a track of that kind we cannot remux
/// (e.g. a Vorbis-only WebM used as the audio input → `-4`).
fn missing_track(file: &Mp4File, kind: TrackKind, role: &str) -> Error {
    let make = |msg: String| -> Error {
        if role == "video" {
            codes::video_format(msg)
        } else {
            codes::audio_format(msg)
        }
    };
    for (k, codec) in &file.unsupported_codecs {
        if *k == kind {
            let supported = if role == "video" {
                "VP9 (V_VP9) or VP8 (V_VP8)"
            } else {
                "Opus (A_OPUS)"
            };
            return make(format!(
                "unsupported {} codec {} in WebM input (supported: {})",
                role, codec, supported
            ));
        }
    }
    make(format!("no {} track in {} input", role, role))
}

/// Progress callback, mirroring `CombinTask$a.b(II)V` (`onProgress`).
pub trait ProgressListener {
    fn on_progress(&mut self, current: i32, total: i32);
}

/// A no-op listener for callers that do not care about progress.
pub struct NoProgress;
impl ProgressListener for NoProgress {
    fn on_progress(&mut self, _current: i32, _total: i32) {}
}

// ---------- box building helpers ----------

fn bx(typ: &[u8; 4], content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 8);
    out.extend_from_slice(&((content.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(typ);
    out.extend_from_slice(content);
    out
}
fn u16b(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn u32b(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}
fn full_box(typ: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(body.len() + 4);
    c.push(version);
    c.extend_from_slice(&(flags & 0xFF_FFFF).to_be_bytes()[1..]);
    c.extend_from_slice(body);
    bx(typ, &c)
}

fn rle_u32(values: &[u32]) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for v in values {
        match out.last_mut() {
            Some((n, last)) if last == v => *n += 1,
            _ => out.push((1, *v)),
        }
    }
    out
}

// ---------- output track bookkeeping ----------

struct OutTrack {
    /// Index of the source sample currently being written.
    next: usize,
    /// Chunk table for this track: (file offset, sample count).
    chunks: Vec<(u64, u32)>,
}

impl OutTrack {
    fn new() -> Self {
        OutTrack {
            next: 0,
            chunks: Vec::new(),
        }
    }
}

fn close_chunk(open: &mut Option<(usize, u64, u32)>, tracks: &mut [OutTrack; 2]) {
    if let Some((slot, off, count)) = open.take() {
        tracks[slot].chunks.push((off, count));
    }
}

#[allow(clippy::too_many_arguments)]
fn write_one(
    slot: usize,
    sample: &Sample,
    data: &[u8],
    out: &mut File,
    pos: &mut u64,
    open_chunk: &mut Option<(usize, u64, u32)>,
    out_tracks: &mut [OutTrack; 2],
) -> CombResult<()> {
    let same_track = matches!(open_chunk, Some((s, _, _)) if *s == slot);
    if same_track {
        if let Some((_, _, count)) = open_chunk.as_mut() {
            *count += 1;
        }
    } else {
        close_chunk(open_chunk, out_tracks);
        *open_chunk = Some((slot, *pos, 1));
    }
    let start = sample.offset as usize;
    let end = start + sample.size as usize;
    let bytes = data
        .get(start..end)
        .ok_or_else(|| codes::write_packet("sample lies outside its input file"))?;
    out.write_all(bytes)
        .map_err(|e| codes::write_packet(e.to_string()))?;
    *pos += sample.size as u64;
    out_tracks[slot].next += 1;
    Ok(())
}

/// Combine `audio_path` + `video_path` into `output_path` (MP4).
/// Argument order matches the original constructor:
/// `CombinTask(audioFilePath, videoFilePath, outputFilePath)`.
pub fn combine(
    audio_path: &Path,
    video_path: &Path,
    output_path: &Path,
    listener: &mut dyn ProgressListener,
) -> CombResult<()> {
    // ---- open + parse inputs (avformat_open_input / find_stream_info) ----
    // Original opens the VIDEO input first.
    let video_data = std::fs::read(video_path)
        .map_err(|e| codes::video_open(format!("{}: {}", video_path.display(), e)))?;
    let video_file: Mp4File = parse_input(&video_data)
        .map_err(|e| codes::video_format(format!("{}: {}", video_path.display(), e)))?;
    let video = video_file
        .video_track()
        .ok_or_else(|| missing_track(&video_file, TrackKind::Video, "video"))?;
    if video.samples.is_empty() {
        return Err(codes::video_format("video track has no samples"));
    }
    let audio_data = std::fs::read(audio_path)
        .map_err(|e| codes::audio_open(format!("{}: {}", audio_path.display(), e)))?;
    let audio_file: Mp4File = parse_input(&audio_data)
        .map_err(|e| codes::audio_format(format!("{}: {}", audio_path.display(), e)))?;
    let audio = audio_file
        .audio_track()
        .ok_or_else(|| missing_track(&audio_file, TrackKind::Audio, "audio"))?;
    if audio.samples.is_empty() {
        return Err(codes::audio_format("audio track has no samples"));
    }
    // ---- alloc output context (format from the output file name) ----
    let out_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if out_name.is_empty() {
        return Err(codes::alloc_context("output path has no file name"));
    }
    // ---- new streams + copy codec contexts (stsd) ----
    for t in [video, audio] {
        if t.stsd_box.len() < 16 {
            return Err(codes::alloc_stream("track has no sample entry"));
        }
        if t.codec.is_empty() {
            return Err(codes::copy_context("could not read codec entry"));
        }
    }
    // ---- create the output file (avio_open) + write header (ftyp) ----
    let mut out = File::create(output_path)
        .map_err(|e| codes::create_file(format!("{}: {}", output_path.display(), e)))?;
    let ftyp = video_file.ftyp_box.clone().unwrap_or_else(default_ftyp);
    out.write_all(&ftyp)
        .map_err(|e| codes::write_header(e.to_string()))?;
    // mdat with 64-bit largesize header; total size known up front.
    let total_bytes: u64 = [video, audio]
        .iter()
        .flat_map(|t| t.samples.iter().map(|s| s.size as u64))
        .sum();
    let mdat_start = out
        .stream_position()
        .map_err(|e| codes::write_header(e.to_string()))?;
    let mut mdat_header = Vec::with_capacity(16);
    mdat_header.extend_from_slice(&1u32.to_be_bytes());
    mdat_header.extend_from_slice(b"mdat");
    mdat_header.extend_from_slice(&(total_bytes + 16).to_be_bytes());
    out.write_all(&mdat_header)
        .map_err(|e| codes::write_header(e.to_string()))?;
    let mut pos = mdat_start + 16;

    // ---- main interleave loop (av_read_frame / av_compare_ts / write) ----
    let mut out_tracks = [OutTrack::new(), OutTrack::new()];
    let total_frames = {
        let est = (video.duration_secs() * video.avg_fps()).round();
        if est > 0.0 {
            est as i32
        } else {
            video.samples.len() as i32
        }
    };
    let mut video_written: i32 = 0;
    // Currently open chunk: (track slot, start offset, sample count)
    let mut open_chunk: Option<(usize, u64, u32)> = None;

    while out_tracks[0].next < video.samples.len() || out_tracks[1].next < audio.samples.len() {
        let v_next = video.samples.get(out_tracks[0].next);
        let a_next = audio.samples.get(out_tracks[1].next);
        let pick_video = match (v_next, a_next) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(v), Some(a)) => {
                // av_compare_ts(next video, next audio) <= 0 -> video first,
                // exactly the original's branch.
                compare_ts(
                    v.dts,
                    (1, video.timescale as i64),
                    a.dts,
                    (1, audio.timescale as i64),
                ) <= 0
            }
            (None, None) => break,
        };
        if pick_video {
            let s = video.samples[out_tracks[0].next];
            write_one(
                0,
                &s,
                &video_data,
                &mut out,
                &mut pos,
                &mut open_chunk,
                &mut out_tracks,
            )?;
            video_written += 1;
            if video_written % 100 == 0 {
                listener.on_progress(video_written, total_frames);
            }
        } else {
            let s = audio.samples[out_tracks[1].next];
            write_one(
                1,
                &s,
                &audio_data,
                &mut out,
                &mut pos,
                &mut open_chunk,
                &mut out_tracks,
            )?;
        }
    }
    close_chunk(&mut open_chunk, &mut out_tracks);

    // ---- write trailer (moov) ----
    let moov = build_moov(video, audio, &out_tracks);
    out.write_all(&moov)
        .and_then(|_| out.flush())
        .map_err(|e| codes::write_trailer(e.to_string()))?;
    Ok(())
}

fn default_ftyp() -> Vec<u8> {
    let mut c = Vec::new();
    c.extend_from_slice(b"isom");
    c.extend_from_slice(&0x200u32.to_be_bytes());
    c.extend_from_slice(b"isomiso2avc1mp41");
    bx(b"ftyp", &c)
}

// ---------- moov construction ----------

fn build_moov(video: &Track, audio: &Track, out_tracks: &[OutTrack; 2]) -> Vec<u8> {
    let movie_timescale = 1000u32;
    let v_dur_ms = rescale_q_rnd(
        video.computed_duration() as i64,
        (1, video.timescale as i64),
        (1, movie_timescale as i64),
    );
    let a_dur_ms = rescale_q_rnd(
        audio.computed_duration() as i64,
        (1, audio.timescale as i64),
        (1, movie_timescale as i64),
    );
    let movie_duration = v_dur_ms.max(a_dur_ms).max(0) as u32;

    let mut mvhd_body = Vec::new();
    mvhd_body.extend_from_slice(&[0, 0, 0, 0]); // version/flags
    mvhd_body.extend_from_slice(&u32b(0)); // creation
    mvhd_body.extend_from_slice(&u32b(0)); // modification
    mvhd_body.extend_from_slice(&u32b(movie_timescale));
    mvhd_body.extend_from_slice(&u32b(movie_duration));
    mvhd_body.extend_from_slice(&u32b(0x0001_0000)); // rate 1.0
    mvhd_body.extend_from_slice(&u16b(0x0100)); // volume 1.0
    mvhd_body.extend_from_slice(&u16b(0)); // reserved
    mvhd_body.extend_from_slice(&[0; 8]); // reserved
    for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        mvhd_body.extend_from_slice(&u32b(m)); // unity matrix
    }
    mvhd_body.extend_from_slice(&[0; 24]); // pre_defined
    mvhd_body.extend_from_slice(&u32b(3)); // next track id
    let mvhd = bx(b"mvhd", &mvhd_body);

    let v_trak = build_trak(video, 1, movie_duration_or(v_dur_ms), &out_tracks[0]);
    let a_trak = build_trak(audio, 2, movie_duration_or(a_dur_ms), &out_tracks[1]);

    let mut moov = Vec::with_capacity(mvhd.len() + v_trak.len() + a_trak.len() + 8);
    moov.extend_from_slice(&((mvhd.len() + v_trak.len() + a_trak.len() + 8) as u32).to_be_bytes());
    moov.extend_from_slice(b"moov");
    moov.extend_from_slice(&mvhd);
    moov.extend_from_slice(&v_trak);
    moov.extend_from_slice(&a_trak);
    moov
}

fn movie_duration_or(ms: i64) -> u32 {
    if ms < 0 {
        0
    } else {
        ms as u32
    }
}

fn build_trak(track: &Track, new_id: u32, duration_ms: u32, out: &OutTrack) -> Vec<u8> {
    // tkhd (version 0, flags = enabled | in_movie | in_preview)
    let mut tkhd_body = Vec::new();
    tkhd_body.extend_from_slice(&[0, 0, 0, 7]);
    tkhd_body.extend_from_slice(&u32b(0));
    tkhd_body.extend_from_slice(&u32b(0));
    tkhd_body.extend_from_slice(&u32b(new_id));
    tkhd_body.extend_from_slice(&u32b(0)); // reserved
    tkhd_body.extend_from_slice(&u32b(duration_ms));
    tkhd_body.extend_from_slice(&[0; 8]); // reserved
    tkhd_body.extend_from_slice(&u16b(0)); // layer
    tkhd_body.extend_from_slice(&u16b(0)); // alternate group
    let volume: u16 = if track.kind == TrackKind::Audio {
        0x0100
    } else {
        0
    };
    tkhd_body.extend_from_slice(&u16b(volume));
    tkhd_body.extend_from_slice(&u16b(0)); // reserved
    for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        tkhd_body.extend_from_slice(&u32b(m));
    }
    tkhd_body.extend_from_slice(&u32b(track.width_fixed));
    tkhd_body.extend_from_slice(&u32b(track.height_fixed));
    let tkhd = bx(b"tkhd", &tkhd_body);

    // mdhd
    let media_duration = {
        let d = track.computed_duration();
        if d == 0 {
            track.duration_units
        } else {
            d
        }
    };
    let mut mdhd_body = Vec::new();
    mdhd_body.extend_from_slice(&[0, 0, 0, 0]);
    mdhd_body.extend_from_slice(&u32b(0));
    mdhd_body.extend_from_slice(&u32b(0));
    mdhd_body.extend_from_slice(&u32b(track.timescale));
    mdhd_body.extend_from_slice(&u32b(media_duration.min(u32::MAX as u64) as u32));
    mdhd_body.extend_from_slice(&u16b(track.language));
    mdhd_body.extend_from_slice(&u16b(0));
    let mdhd = bx(b"mdhd", &mdhd_body);

    let stbl = build_stbl(track, out);
    // dinf: self-contained dref
    let url = full_box(b"url ", 0, 1, &[]);
    let mut dref_body = Vec::new();
    dref_body.extend_from_slice(&[0, 0, 0, 0]);
    dref_body.extend_from_slice(&u32b(1));
    dref_body.extend_from_slice(&url);
    let dinf = bx(b"dinf", &bx(b"dref", &dref_body));

    let mut minf_content = Vec::new();
    minf_content.extend_from_slice(&track.media_header_box);
    minf_content.extend_from_slice(&dinf);
    minf_content.extend_from_slice(&stbl);
    let minf = bx(b"minf", &minf_content);

    let mut mdia_content = Vec::new();
    mdia_content.extend_from_slice(&mdhd);
    mdia_content.extend_from_slice(&track.hdlr_box);
    mdia_content.extend_from_slice(&minf);
    let mdia = bx(b"mdia", &mdia_content);

    let mut trak_content = Vec::new();
    trak_content.extend_from_slice(&tkhd);
    trak_content.extend_from_slice(&mdia);
    bx(b"trak", &trak_content)
}

fn build_stbl(track: &Track, out: &OutTrack) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&track.stsd_box);
    // stts
    let durations: Vec<u32> = track.samples.iter().map(|s| s.duration).collect();
    let mut stts_body = Vec::new();
    stts_body.extend_from_slice(&[0, 0, 0, 0]);
    let runs = rle_u32(&durations);
    stts_body.extend_from_slice(&u32b(runs.len() as u32));
    for (n, d) in &runs {
        stts_body.extend_from_slice(&u32b(*n));
        stts_body.extend_from_slice(&u32b(*d));
    }
    content.extend_from_slice(&bx(b"stts", &stts_body));
    // stss (only when not every sample is a keyframe)
    if track.samples.iter().any(|s| !s.sync) {
        let mut body = Vec::new();
        body.extend_from_slice(&[0, 0, 0, 0]);
        let idx: Vec<u32> = track
            .samples
            .iter()
            .enumerate()
            .filter(|(_, s)| s.sync)
            .map(|(i, _)| (i + 1) as u32)
            .collect();
        body.extend_from_slice(&u32b(idx.len() as u32));
        for i in idx {
            body.extend_from_slice(&u32b(i));
        }
        content.extend_from_slice(&bx(b"stss", &body));
    }
    // ctts (only when composition offsets exist)
    if track.samples.iter().any(|s| s.cts_offset != 0) {
        let signed = track.samples.iter().any(|s| s.cts_offset < 0);
        let offsets: Vec<u32> = track.samples.iter().map(|s| s.cts_offset as u32).collect();
        let runs = rle_u32(&offsets);
        let mut body = Vec::new();
        body.push(if signed { 1 } else { 0 });
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(&u32b(runs.len() as u32));
        for (n, d) in &runs {
            body.extend_from_slice(&u32b(*n));
            body.extend_from_slice(&u32b(*d));
        }
        content.extend_from_slice(&bx(b"ctts", &body));
    }
    // stsc
    let mut stsc_body = Vec::new();
    stsc_body.extend_from_slice(&[0, 0, 0, 0]);
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();
    for (i, (_, count)) in out.chunks.iter().enumerate() {
        let first_chunk = (i + 1) as u32;
        match entries.last() {
            Some((_, last_count, _)) if last_count == count && i > 0 => {}
            _ => entries.push((first_chunk, *count, 1)),
        }
    }
    if entries.is_empty() {
        entries.push((1, 0, 1));
    }
    stsc_body.extend_from_slice(&u32b(entries.len() as u32));
    for (f, c, d) in &entries {
        stsc_body.extend_from_slice(&u32b(*f));
        stsc_body.extend_from_slice(&u32b(*c));
        stsc_body.extend_from_slice(&u32b(*d));
    }
    content.extend_from_slice(&bx(b"stsc", &stsc_body));
    // stsz
    let mut stsz_body = Vec::new();
    stsz_body.extend_from_slice(&[0, 0, 0, 0]);
    stsz_body.extend_from_slice(&u32b(0));
    stsz_body.extend_from_slice(&u32b(track.samples.len() as u32));
    for s in &track.samples {
        stsz_body.extend_from_slice(&u32b(s.size));
    }
    content.extend_from_slice(&bx(b"stsz", &stsz_body));
    // stco / co64
    let use64 = out.chunks.iter().any(|(off, _)| *off > u32::MAX as u64);
    let mut co_body = Vec::new();
    co_body.extend_from_slice(&[0, 0, 0, 0]);
    co_body.extend_from_slice(&u32b(out.chunks.len() as u32));
    if use64 {
        for (off, _) in &out.chunks {
            co_body.extend_from_slice(&off.to_be_bytes());
        }
        content.extend_from_slice(&bx(b"co64", &co_body));
    } else {
        for (off, _) in &out.chunks {
            co_body.extend_from_slice(&u32b(*off as u32));
        }
        content.extend_from_slice(&bx(b"stco", &co_body));
    }
    bx(b"stbl", &content)
}

//! Integration tests for the WebM input path: real WebM fixtures
//! (generated with FFmpeg — see `tests/fixtures/README.md`) are remuxed
//! to MP4 through the unchanged `combvideo` API, and the output is
//! verified by re-parsing it with the library's own `probe` and
//! comparing every sample byte-for-byte against the WebM input.
//!
//! Fixture packet counts below were confirmed with
//! `ffprobe -count_packets` at generation time:
//! vp9_opus.webm = 25 VP9 + 51 Opus, vp8_opus.webm = 25 VP8 + 51 Opus.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use libvideo::{combine, combvideo, NoProgress};

const VP9_OPUS: &[u8] = include_bytes!("fixtures/vp9_opus.webm");
const VP8_OPUS: &[u8] = include_bytes!("fixtures/vp8_opus.webm");
const VORBIS: &[u8] = include_bytes!("fixtures/vorbis.webm");

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn tmpdir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("libvideo-webm-test-{}-{}", std::process::id(), n));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &PathBuf, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// Assert the output MP4 carries exactly the input WebM's samples:
/// same counts, same bytes, sane timescales/durations.
fn assert_remux_matches(input: &PathBuf, output: &PathBuf, video_codec: &str) {
    let in_probe = libvideo::probe(input).expect("webm input must probe");
    let out_probe = libvideo::probe(output).expect("output must probe as mp4");
    let iv = in_probe.video_track().expect("input video track");
    let ia = in_probe.audio_track().expect("input audio track");
    let ov = out_probe.video_track().expect("output video track");
    let oa = out_probe.audio_track().expect("output audio track");

    assert_eq!(ov.codec, video_codec);
    assert_eq!(oa.codec, "Opus");
    assert_eq!(ov.samples.len(), iv.samples.len());
    assert_eq!(oa.samples.len(), ia.samples.len());
    assert_eq!(ov.timescale, 90_000);
    assert_eq!(oa.timescale, 48_000);
    assert_eq!(ov.width_fixed, 320 << 16);
    assert_eq!(ov.height_fixed, 240 << 16);
    // 25 fps fixture: first video duration is 40 ms = 3600 @ 90 kHz.
    assert_eq!(ov.samples[0].duration, 3600);
    assert!(ov.samples[0].sync, "first video sample is the keyframe");
    assert!(ov.samples.iter().all(|s| s.duration > 0));
    assert!(oa.samples.iter().all(|s| s.duration > 0));

    let in_bytes = std::fs::read(input).unwrap();
    let out_bytes = std::fs::read(output).unwrap();
    for (o, i) in ov.samples.iter().zip(iv.samples.iter()) {
        assert_eq!(
            &out_bytes[o.offset as usize..(o.offset + o.size as u64) as usize],
            &in_bytes[i.offset as usize..(i.offset + i.size as u64) as usize],
            "video sample payload must be copied verbatim"
        );
    }
    for (o, i) in oa.samples.iter().zip(ia.samples.iter()) {
        assert_eq!(
            &out_bytes[o.offset as usize..(o.offset + o.size as u64) as usize],
            &in_bytes[i.offset as usize..(i.offset + i.size as u64) as usize],
            "audio sample payload must be copied verbatim"
        );
    }
}

#[test]
fn webm_vp9_opus_combines_to_mp4() {
    let dir = tmpdir();
    // One WebM carrying both tracks, passed as both inputs — the
    // natural shape for a WebM download pair.
    let v = write(&dir, "video.webm", VP9_OPUS);
    let a = write(&dir, "audio.webm", VP9_OPUS);
    let out = dir.join("out.mp4");
    assert_eq!(combvideo(&a, &v, &out), 0);
    let probed = libvideo::probe(&out).unwrap();
    assert_eq!(probed.video_track().unwrap().samples.len(), 25);
    assert_eq!(probed.audio_track().unwrap().samples.len(), 51);
    assert_remux_matches(&v, &out, "vp09");
}

#[test]
fn webm_vp8_opus_combines_to_mp4() {
    let dir = tmpdir();
    let v = write(&dir, "video.webm", VP8_OPUS);
    let a = write(&dir, "audio.webm", VP8_OPUS);
    let out = dir.join("out.mp4");
    assert_eq!(combvideo(&a, &v, &out), 0);
    assert_remux_matches(&v, &out, "vp08");
}

#[test]
fn missing_webm_video_is_still_the_open_error() {
    // Dispatch must not change the open-error codes: a missing video
    // file is -3 regardless of the audio input's container.
    let dir = tmpdir();
    let a = write(&dir, "audio.webm", VP9_OPUS);
    let out = dir.join("out.mp4");
    assert_eq!(combvideo(&a, &dir.join("nope.webm"), &out), -3);
}

#[test]
fn vorbis_webm_audio_is_rejected_with_audio_format_error() {
    let dir = tmpdir();
    let v = write(&dir, "video.webm", VP9_OPUS);
    let a = write(&dir, "audio.webm", VORBIS);
    let out = dir.join("out.mp4");
    // A_VORBIS cannot be written into MP4 by this remuxer: the
    // original's AUDIO_INPUT_FORMAT_ERROR (-4), with the codec named.
    assert_eq!(combvideo(&a, &v, &out), -4);
    let err = combine(&a, &v, &out, &mut NoProgress).unwrap_err();
    assert_eq!(err.code(), -4);
    assert_eq!(err.name(), "AUDIO_INPUT_FORMAT_ERROR");
    assert!(
        format!("{}", err).contains("A_VORBIS"),
        "error should name the unsupported codec, got: {}",
        err
    );
}

#[test]
fn vorbis_webm_as_video_is_rejected_with_video_format_error() {
    let dir = tmpdir();
    // The Vorbis fixture has no video track at all.
    let v = write(&dir, "video.webm", VORBIS);
    let a = write(&dir, "audio.webm", VP9_OPUS);
    let out = dir.join("out.mp4");
    assert_eq!(combvideo(&a, &v, &out), -5);
}

#[test]
fn truncated_webm_is_a_format_error() {
    let dir = tmpdir();
    let truncated = &VP9_OPUS[..200];
    let v = write(&dir, "video.webm", truncated);
    let a = write(&dir, "audio.webm", VP9_OPUS);
    let out = dir.join("out.mp4");
    assert_eq!(combvideo(&a, &v, &out), -5);
    // ...and symmetrically on the audio side.
    let v2 = write(&dir, "video2.webm", VP9_OPUS);
    let a2 = write(&dir, "audio2.webm", truncated);
    assert_eq!(combvideo(&a2, &v2, &out), -4);
}

#[test]
fn webm_probe_reports_tracks_and_samples() {
    let dir = tmpdir();
    let f = write(&dir, "in.webm", VP9_OPUS);
    let probed = libvideo::probe(&f).expect("probe must parse webm");
    let v = probed.video_track().unwrap();
    let a = probed.audio_track().unwrap();
    assert_eq!(v.codec, "vp09");
    assert_eq!(a.codec, "Opus");
    assert_eq!(v.samples.len(), 25);
    assert_eq!(a.samples.len(), 51);
    assert_eq!(v.samples[1].dts, 3600); // frame 2 at 40 ms, 90 kHz scale
}

//! Codec tests for the real pure-Rust AAC-LC decoder and MP3 encoder.
//! NOTE (write-only wave): these tests were written without a local
//! build — they are executed by GitHub Actions CI.
//!
//! Fixtures (see the crate README for provenance):
//! - `fixtures/tone.aac` — ADTS AAC-LC, 44.1 kHz stereo, 14 frames:
//!   440 Hz (L) + 660 Hz (R) sines at amplitude 0.5, 0.3 s.
//! - `fixtures/tone.m4a` — the same audio in an MP4 container.

use mp3cvt::convert::{AacDecoder, Mp3Encoder};
use mp3cvt::{LcAacDecoder, ShineMp3Encoder};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn tmp_path(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("mp3cvt-codec-test-{}-{n}-{tag}", std::process::id()))
}

/// Count ADTS frames by walking the headers.
fn count_adts_frames(data: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut n = 0usize;
    while pos + 7 <= data.len() {
        assert_eq!(data[pos], 0xff, "ADTS sync byte 0");
        assert_eq!(data[pos + 1] & 0xf0, 0xf0, "ADTS sync byte 1");
        let frame_length = (((data[pos + 3] & 0x03) as usize) << 11)
            | ((data[pos + 4] as usize) << 3)
            | (((data[pos + 5] >> 5) & 0x07) as usize);
        assert!(frame_length >= 7 && pos + frame_length <= data.len());
        n += 1;
        pos += frame_length;
    }
    assert_eq!(pos, data.len(), "ADTS stream must be consumed exactly");
    n
}

#[test]
fn decode_adts_fixture_to_pcm() {
    let data = include_bytes!("fixtures/tone.aac");
    let frames = count_adts_frames(data);
    assert_eq!(frames, 14);
    let (pcm, rate, channels) = mp3cvt::decode_adts_stream(data).expect("AAC-LC decode");
    assert_eq!(rate, 44100);
    assert_eq!(channels, 2);
    assert_eq!(pcm.len(), frames * 1024 * 2, "1024 samples per channel per frame");
    // Non-silence: the fixture is a pair of 0.5-amplitude sines, so the
    // RMS must be a substantial fraction of full scale.
    let sum_sq: f64 = pcm.iter().map(|&s| (s as f64) * (s as f64)).sum();
    let rms = (sum_sq / pcm.len() as f64).sqrt();
    assert!(rms > 3000.0, "decoded PCM should be loud, RMS = {rms}");
    // The second half must be just as loud (steady tones, not a blip).
    let half = &pcm[pcm.len() / 2..];
    let sum_sq2: f64 = half.iter().map(|&s| (s as f64) * (s as f64)).sum();
    let rms2 = (sum_sq2 / half.len() as f64).sqrt();
    assert!(rms2 > 3000.0, "second-half RMS = {rms2}");
}

#[test]
fn decoder_rejects_non_lc_object_type() {
    // AudioSpecificConfig for AAC Main (object type 1), 44100 Hz.
    let mut dec = LcAacDecoder::new();
    let asc = [0x0a, 0x10u8];
    assert!(dec.configure(&asc, 44100, 2).is_err());
}

/// Parse one MP3 frame header at `pos`; returns
/// (frame_length, bitrate_index, samplerate_index).
fn parse_mp3_header(data: &[u8], pos: usize) -> (usize, u8, u8) {
    assert!(pos + 4 <= data.len(), "frame header truncated");
    let b = &data[pos..pos + 4];
    assert_eq!(b[0], 0xff, "sync byte");
    assert_eq!(b[1] & 0xe0, 0xe0, "sync bits");
    assert_eq!((b[1] >> 3) & 0x03, 0x03, "MPEG-1 version bits");
    assert_eq!((b[1] >> 1) & 0x03, 0x01, "Layer III bits");
    let br_index = (b[2] >> 4) & 0x0f;
    let sr_index = (b[2] >> 2) & 0x03;
    let padding = ((b[2] >> 1) & 0x01) as usize;
    assert!(br_index >= 1 && br_index <= 14, "bitrate index {br_index}");
    assert!(sr_index <= 2, "sample rate index {sr_index}");
    const BITRATES: [usize; 14] = [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const RATES: [usize; 3] = [44100, 48000, 32000];
    let len = 144 * BITRATES[(br_index - 1) as usize] * 1000 / RATES[sr_index as usize] + padding;
    (len, br_index, sr_index)
}

/// Walk a whole MP3 stream frame by frame; returns the frame count.
fn walk_mp3_frames(data: &[u8], want_br_index: u8) -> usize {
    let mut pos = 0usize;
    let mut n = 0usize;
    while pos < data.len() {
        let (len, br_index, _) = parse_mp3_header(data, pos);
        assert_eq!(br_index, want_br_index, "bitrate index of frame {n}");
        assert!(pos + len <= data.len(), "frame {n} overruns the stream");
        n += 1;
        pos += len;
    }
    assert_eq!(pos, data.len(), "frames must tile the stream exactly");
    n
}

#[test]
fn encode_sine_to_parseable_mp3() {
    // One second of a 440 Hz stereo sine at amplitude 12000.
    let total = 44100usize;
    let mut pcm = Vec::with_capacity(total * 2);
    for i in 0..total {
        let v = (2.0 * std::f64::consts::PI * 440.0 * i as f64 / 44100.0).sin() * 12000.0;
        pcm.push(v as i16);
        pcm.push(v as i16);
    }
    let mut enc = ShineMp3Encoder::new();
    enc.configure(44100, 2, 128).expect("encoder configure");
    let mut out = enc.encode(&pcm).expect("encode");
    out.extend_from_slice(&enc.flush().expect("flush"));
    assert!(!out.is_empty());
    // 128 kbps is bitrate index 9; 44100 samples make ceil(44100/1152)
    // = 39 frames (the last one zero-padded by flush).
    let frames = walk_mp3_frames(&out, 9);
    assert_eq!(frames, 39, "frame count for 1 s at 44.1 kHz");
    // The frames must carry the tone, not silence: in the first
    // frame's side information, granule 0 / channel 0's
    // part2_3_length (bits 52..64 of the frame) counts scalefactor
    // bits (always 74) plus the spectral Huffman data. A silent frame
    // would read exactly 74; a 440 Hz tone at this amplitude needs
    // substantially more.
    let part2_3 = (((out[6] & 0x0f) as usize) << 8) | out[7] as usize;
    assert!(
        part2_3 > 150,
        "part2_3_length {part2_3} looks like a silent frame"
    );
}

#[test]
fn encode_mono_and_other_bitrate() {
    let total = 22050usize;
    let mut pcm = Vec::with_capacity(total);
    for i in 0..total {
        let v = (2.0 * std::f64::consts::PI * 880.0 * i as f64 / 44100.0).sin() * 9000.0;
        pcm.push(v as i16);
    }
    let mut enc = ShineMp3Encoder::new();
    enc.configure(44100, 1, 64).expect("encoder configure");
    let mut out = enc.encode(&pcm).expect("encode");
    out.extend_from_slice(&enc.flush().expect("flush"));
    // 64 kbps is bitrate index 5; ceil(22050/1152) = 20 frames.
    let frames = walk_mp3_frames(&out, 5);
    assert_eq!(frames, 20, "mono frame count");
}

#[test]
fn end_to_end_m4a_to_mp3() {
    let src = tmp_path("tone-in.m4a");
    let dst = tmp_path("tone-out.mp3");
    std::fs::write(&src, include_bytes!("fixtures/tone.m4a")).unwrap();
    let ok = mp3cvt::convert_m4a_to_mp3(777_001, &src, &dst, 128);
    assert!(ok, "end-to-end conversion of the fixture must succeed");
    let out = std::fs::read(&dst).unwrap();
    assert!(out.len() > 2000, "MP3 output should be substantial");
    // 0.3 s of audio: 14 AAC frames -> 14336 samples -> 13 MP3 frames.
    let frames = walk_mp3_frames(&out, 9);
    assert!((12..=14).contains(&frames), "MP3 frame count {frames}");
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
}

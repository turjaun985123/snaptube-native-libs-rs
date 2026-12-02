//! Integration tests with synthetic MP4/M4A fixtures.
//! NOTE (write-only wave): these tests were written without a local
//! build — they are executed by GitHub Actions CI. See README
//! ("Verification status: UNVERIFIED — awaiting CI").

use mp3cvt::{Error, MetaValue};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

// ---------- box helpers ----------

fn bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 8);
    v.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    v.extend_from_slice(typ);
    v.extend_from_slice(payload);
    v
}

fn full_bx(typ: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 4];
    body.extend_from_slice(payload);
    bx(typ, &body)
}

fn u32b(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// AAC LC, 44100 Hz, stereo AudioSpecificConfig.
const ASC: [u8; 2] = [0x12, 0x10];

fn esds_box() -> Vec<u8> {
    // DecoderSpecificInfo descriptor (tag 0x05) carrying the ASC.
    let mut dsi = vec![0x05u8, 0x02];
    dsi.extend_from_slice(&ASC);
    // DecoderConfigDescriptor (tag 0x04): 13 fixed bytes + DSI.
    let mut dc = vec![0x04u8, (13 + dsi.len()) as u8];
    dc.extend_from_slice(&[0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    dc.extend_from_slice(&dsi);
    // SLConfigDescriptor (tag 0x06).
    let sl = vec![0x06u8, 0x01, 0x02];
    // ES_Descriptor (tag 0x03): ES_ID(2) + flags(1) + DC + SL.
    let mut es = vec![0x03u8, (3 + dc.len() + sl.len()) as u8, 0x00, 0x00, 0x00];
    es.extend_from_slice(&dc);
    es.extend_from_slice(&sl);
    full_bx(b"esds", &es)
}

fn mp4a_stsd() -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(b"mp4a");
    entry.extend_from_slice(&[0; 6]); // reserved
    entry.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
    entry.extend_from_slice(&[0; 8]); // version/revision/vendor
    entry.extend_from_slice(&2u16.to_be_bytes()); // channels
    entry.extend_from_slice(&16u16.to_be_bytes()); // samplesize
    entry.extend_from_slice(&[0; 4]); // compression + packet size
    entry.extend_from_slice(&((44100u32) << 16).to_be_bytes()); // samplerate 16.16
    entry.extend_from_slice(&esds_box());
    let mut e = Vec::new();
    e.extend_from_slice(&((entry.len() + 4) as u32).to_be_bytes());
    e.extend_from_slice(&entry);
    let mut p = Vec::new();
    p.extend_from_slice(&u32b(1));
    p.extend_from_slice(&e);
    full_bx(b"stsd", &p)
}

fn audio_trak(sample_sizes: &[u32], chunk_offset: u32, timescale: u32) -> Vec<u8> {
    let mut tkhd_p = Vec::new();
    tkhd_p.extend_from_slice(&u32b(0));
    tkhd_p.extend_from_slice(&u32b(0));
    tkhd_p.extend_from_slice(&u32b(1)); // track id
    tkhd_p.extend_from_slice(&u32b(0));
    tkhd_p.extend_from_slice(&u32b(0)); // duration
    let tkhd = full_bx(b"tkhd", &tkhd_p);

    let mut mdhd_p = Vec::new();
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&u32b(timescale));
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&[0x55, 0xc4]);
    mdhd_p.extend_from_slice(&[0, 0]);
    let mdhd = full_bx(b"mdhd", &mdhd_p);

    let mut hdlr_p = Vec::new();
    hdlr_p.extend_from_slice(&u32b(0));
    hdlr_p.extend_from_slice(b"soun");
    hdlr_p.extend_from_slice(&[0; 12]);
    hdlr_p.extend_from_slice(b"SoundHandle\0");
    let hdlr = full_bx(b"hdlr", &hdlr_p);

    let mut stts_p = Vec::new();
    stts_p.extend_from_slice(&u32b(1));
    stts_p.extend_from_slice(&u32b(sample_sizes.len() as u32));
    stts_p.extend_from_slice(&u32b(1024));
    let stts = full_bx(b"stts", &stts_p);

    let mut stsc_p = Vec::new();
    stsc_p.extend_from_slice(&u32b(1));
    stsc_p.extend_from_slice(&u32b(1));
    stsc_p.extend_from_slice(&u32b(sample_sizes.len() as u32));
    stsc_p.extend_from_slice(&u32b(1));
    let stsc = full_bx(b"stsc", &stsc_p);

    let mut stsz_p = Vec::new();
    stsz_p.extend_from_slice(&u32b(0));
    stsz_p.extend_from_slice(&u32b(sample_sizes.len() as u32));
    for s in sample_sizes {
        stsz_p.extend_from_slice(&u32b(*s));
    }
    let stsz = full_bx(b"stsz", &stsz_p);

    let mut stco_p = Vec::new();
    stco_p.extend_from_slice(&u32b(1));
    stco_p.extend_from_slice(&u32b(chunk_offset));
    let stco = full_bx(b"stco", &stco_p);

    let stbl = bx(b"stbl", &[mp4a_stsd(), stts, stsc, stsz, stco].concat());
    let smhd = full_bx(b"smhd", &[0, 0, 0, 0]);
    let minf = bx(b"minf", &[smhd, stbl].concat());
    let mdia = bx(b"mdia", &[mdhd, hdlr, minf].concat());
    bx(b"trak", &[tkhd, mdia].concat())
}

fn ilst_item(key: &[u8; 4], dtype: u32, value: &[u8]) -> Vec<u8> {
    let mut dp = Vec::new();
    dp.extend_from_slice(&u32b(dtype));
    dp.extend_from_slice(&u32b(0)); // locale
    dp.extend_from_slice(value);
    let data = bx(b"data", &dp);
    bx(key, &data)
}

/// A minimal M4A: ftyp + mdat(3 samples) + moov(1 mp4a track + metadata).
fn make_m4a() -> (Vec<u8>, Vec<Vec<u8>>) {
    let samples: Vec<Vec<u8>> = vec![vec![0x11; 10], vec![0x22; 14], vec![0x33; 6]];
    let sizes: Vec<u32> = samples.iter().map(|s| s.len() as u32).collect();
    let ftyp = bx(b"ftyp", b"M4A \0\0\0\0M4A mp42");
    let chunk_offset = (ftyp.len() + 8) as u32;
    let mdat = bx(b"mdat", &samples.concat());
    let trak = audio_trak(&sizes, chunk_offset, 44100);
    let ilst = bx(
        b"ilst",
        &[
            ilst_item(b"\xa9nam", 1, "Test Title".as_bytes()),
            ilst_item(b"\xa9lyr", 1, "la la lyrics".as_bytes()),
        ]
        .concat(),
    );
    let mut meta_inner = Vec::new();
    let mut hdlr_p = Vec::new();
    hdlr_p.extend_from_slice(&u32b(0));
    hdlr_p.extend_from_slice(b"mdir");
    hdlr_p.extend_from_slice(&[0; 12]);
    meta_inner.extend_from_slice(&full_bx(b"hdlr", &hdlr_p));
    meta_inner.extend_from_slice(&ilst);
    let meta = full_bx(b"meta", &meta_inner);
    let udta = bx(b"udta", &meta);
    let moov = bx(b"moov", &[trak, udta].concat());
    ([ftyp, mdat, moov].concat(), samples)
}

fn tmp_path(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("mp3cvt-test-{}-{n}-{tag}", std::process::id()))
}

// ---------- parser tests ----------

#[test]
fn parses_synthetic_m4a() {
    let (data, samples) = make_m4a();
    let file = mp3cvt::mp4::parse(&data).expect("parse");
    let track = file.aac_track().expect("aac track");
    assert_eq!(track.codec, "mp4a");
    assert_eq!(track.sample_rate, 44100);
    assert_eq!(track.channels, 2);
    assert_eq!(track.audio_specific_config, ASC.to_vec());
    assert_eq!(track.samples.len(), 3);
    for (parsed, raw) in track.samples.iter().zip(samples.iter()) {
        let start = parsed.offset as usize;
        assert_eq!(&data[start..start + parsed.size as usize], raw.as_slice());
        assert_eq!(parsed.duration, 1024);
    }
    assert!((track.duration_secs() - 3.0 * 1024.0 / 44100.0).abs() < 1e-9);
}

#[test]
fn parses_metadata_and_lyrics() {
    let (data, _) = make_m4a();
    let file = mp3cvt::mp4::parse(&data).expect("parse");
    assert_eq!(
        file.meta("\u{a9}nam"),
        Some(&MetaValue::Text("Test Title".to_string()))
    );
    assert_eq!(file.lyrics(), Some("la la lyrics"));
}

#[test]
fn asc_parse() {
    assert_eq!(mp3cvt::mp4::parse_asc(&ASC), Some((44100, 2)));
    assert_eq!(mp3cvt::mp4::parse_asc(&[]), None);
    assert_eq!(mp3cvt::mp4::parse_asc(&[0x12]), None);
    // Mono is forced to stereo by the original's ASC parser
    // (`if (param_2[0x10] == 1) param_2[0x10] = 2;`): AAC-LC /
    // 44100 Hz / channelConfiguration 1 = bytes 0x12 0x08.
    assert_eq!(mp3cvt::mp4::parse_asc(&[0x12, 0x08]), Some((44100, 2)));
}

#[test]
fn rejects_non_mp4() {
    let junk = b"this is not an mp4 file at all".to_vec();
    match mp3cvt::mp4::parse(&junk) {
        Err(Error::NotMp4) => {}
        other => panic!("expected NotMp4, got {other:?}"),
    }
    assert!(!mp3cvt::mp4::starts_with_ftyp(&junk));
}

// ---------- bitrate clamp (recovered rule) ----------

#[test]
fn bitrate_clamp_matches_original() {
    assert_eq!(mp3cvt::clamp_bitrate(128), 128);
    assert_eq!(mp3cvt::clamp_bitrate(8), 8);
    assert_eq!(mp3cvt::clamp_bitrate(320), 320);
    assert_eq!(mp3cvt::clamp_bitrate(321), 128);
    assert_eq!(mp3cvt::clamp_bitrate(7), 128);
    assert_eq!(mp3cvt::clamp_bitrate(0), 128);
    assert_eq!(mp3cvt::clamp_bitrate(-5), 128);
    assert_eq!(mp3cvt::clamp_bitrate(9999), 128);
}

// ---------- API / error-path tests ----------

#[test]
fn probe_missing_file_is_io_code_1() {
    let missing = tmp_path("missing.m4a");
    match mp3cvt::probe_convertible(&missing) {
        Err(e) => assert_eq!(e.callback_code(), Some(1)),
        Ok(_) => panic!("expected error"),
    }
}

#[test]
fn probe_non_mp4_is_code_10() {
    let p = tmp_path("junk.m4a");
    std::fs::write(&p, b"definitely not mp4 content").unwrap();
    match mp3cvt::probe_convertible(&p) {
        Err(Error::NotMp4) => {}
        other => panic!("expected NotMp4, got {other:?}"),
    }
    assert_eq!(Error::NotMp4.callback_code(), Some(10));
    let _ = std::fs::remove_file(&p);
}

#[test]
fn jni_mirror_with_undecodable_samples_returns_false_and_writes_nothing() {
    let (data, _) = make_m4a();
    let src = tmp_path("in.m4a");
    let dst = tmp_path("out.mp3");
    std::fs::write(&src, &data).unwrap();
    let ok = mp3cvt::convert_m4a_to_mp3(424_001, &src, &dst, 192);
    assert!(!ok, "synthetic samples are not valid AAC, so conversion must fail");
    assert!(!dst.exists(), "no output may be fabricated");
    let _ = std::fs::remove_file(&src);
}

// ---------- full pipeline with stub codecs ----------

struct StubDecoder;
impl mp3cvt::AacDecoder for StubDecoder {
    fn configure(&mut self, asc: &[u8], sample_rate: u32, channels: u16) -> mp3cvt::CvtResult<()> {
        assert_eq!(asc, ASC.to_vec().as_slice());
        assert_eq!(sample_rate, 44100);
        assert_eq!(channels, 2);
        Ok(())
    }
    fn decode_frame(&mut self, frame: &[u8]) -> mp3cvt::CvtResult<Vec<i16>> {
        // 1024 samples per channel, stereo, filled from the frame byte.
        Ok(vec![frame.first().copied().unwrap_or(0) as i16; 1024 * 2])
    }
}

struct StubEncoder {
    configured_bitrate: i32,
}
impl mp3cvt::Mp3Encoder for StubEncoder {
    fn configure(&mut self, _sr: u32, _ch: u16, bitrate: i32) -> mp3cvt::CvtResult<()> {
        self.configured_bitrate = bitrate;
        Ok(())
    }
    fn encode(&mut self, pcm: &[i16]) -> mp3cvt::CvtResult<Vec<u8>> {
        // Fake frame-sync header + one byte per 1024 PCM samples.
        let mut v = vec![0xff, 0xfb];
        v.extend(std::iter::repeat(0x55).take(pcm.len() / 1024));
        Ok(v)
    }
    fn flush(&mut self) -> mp3cvt::CvtResult<Vec<u8>> {
        Ok(vec![0xaa])
    }
}

struct CollectProgress(Vec<i32>);
impl mp3cvt::ProgressListener for CollectProgress {
    fn on_progress(&mut self, percent: i32) {
        self.0.push(percent);
    }
}

#[test]
fn pipeline_with_stub_codecs() {
    let (data, _) = make_m4a();
    let src = tmp_path("pipe-in.m4a");
    let dst = tmp_path("pipe-out.mp3");
    std::fs::write(&src, &data).unwrap();
    let mut dec = StubDecoder;
    let mut enc = StubEncoder { configured_bitrate: 0 };
    let mut prog = CollectProgress(Vec::new());
    let report = mp3cvt::convert_with_codecs(
        424_002, &src, &dst, 9999, &mut dec, &mut enc, &mut prog,
    )
    .expect("conversion with stub codecs");
    assert_eq!(report.frames, 3);
    assert_eq!(report.bitrate_kbps, 128, "9999 must clamp to the 128 default");
    assert_eq!(enc.configured_bitrate, 128);
    assert_eq!(report.pcm_samples_per_channel, 3 * 1024);
    assert_eq!(prog.0.last(), Some(&100));
    let out = std::fs::read(&dst).unwrap();
    assert_eq!(out.len() as u64, report.mp3_bytes);
    assert!(out.starts_with(&[0xff, 0xfb]));
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
}

#[test]
fn cancelled_conversion_errors_and_removes_output() {
    let (data, _) = make_m4a();
    let src = tmp_path("cancel-in.m4a");
    let dst = tmp_path("cancel-out.mp3");
    std::fs::write(&src, &data).unwrap();
    let token = 424_003;
    mp3cvt::convert::cancel_convert(token);
    assert!(mp3cvt::is_cancelled(token));
    let mut dec = StubDecoder;
    let mut enc = StubEncoder { configured_bitrate: 0 };
    let mut prog = CollectProgress(Vec::new());
    let res = mp3cvt::convert_with_codecs(token, &src, &dst, 128, &mut dec, &mut enc, &mut prog);
    assert_eq!(res, Err(Error::Cancelled));
    assert!(!dst.exists());
    let _ = std::fs::remove_file(&src);
}

// ---------- MP3_PREFER_BITRATE (recovered from classes5.dex) ----------

#[test]
fn mp3_prefer_bitrate_matches_java_constant() {
    // com.snaptube.taskManager.M4a2Mp3Task.MP3_PREFER_BITRATE,
    // `public static final int` in classes5.dex: second entry of the
    // class's static_values array, encoded_value type 0x04 (INT),
    // payload bytes 80 00 little-endian = 128.
    assert_eq!(mp3cvt::MP3_PREFER_BITRATE, 128);
    assert_eq!(mp3cvt::convert::MP3_PREFER_BITRATE, 128);
    assert_eq!(mp3cvt::M4a2Mp3Task::PREFER_BITRATE, 128);
    // The preferred value is inside the native clamp's accepted
    // range, so it passes through clamp_bitrate unchanged.
    assert_eq!(mp3cvt::clamp_bitrate(mp3cvt::MP3_PREFER_BITRATE), 128);
}

// ---------- DASH convert return codes (recovered from libmp3cvt.so) ----------

#[test]
fn dash_convert_result_codes_match_native() {
    use mp3cvt::DashConvertResult as R;
    // DASH2MPEG::convert @ ELF 0x7d068 (Ghidra decompile +
    // disassembly): 0 on success, negative codes on failure; the
    // JNI wrapper @ 0x809b4 sign-extends the int to jlong.
    let expected: [(R, i32); 9] = [
        (R::Success, 0),
        (R::SourceOpenFailed, -2),
        (R::DestinationOpenFailed, -3),
        (R::Mp4ffOpenFailed, -4),
        (R::NoAacTrack, -5),
        (R::FtypBoxFailed, -6),
        (R::FreeBoxWriteFailed, -7),
        (R::CombineMdatFailed, -8),
        (R::WriteMoovFailed, -9),
    ];
    assert_eq!(R::ALL.len(), expected.len());
    for (result, code) in expected {
        assert_eq!(result.code(), code);
        assert_eq!(R::from_code(code as i64), Some(result));
        assert_eq!(result.is_success(), code == 0);
        assert!(R::ALL.contains(&result));
    }
    // Round-trip every declared code.
    for result in R::ALL {
        assert_eq!(R::from_code(result.code() as i64), Some(result));
    }
    // Values the original never produces: -1 (the gap in the table)
    // and every positive value (it never returns a count).
    assert_eq!(R::from_code(-1), None);
    assert_eq!(R::from_code(1), None);
    assert_eq!(R::from_code(2), None);
    assert_eq!(R::from_code(i64::MAX), None);
    assert_eq!(R::from_code(-10), None);
}

// ---------- DASH tests ----------

fn make_fmp4() -> (Vec<u8>, Vec<Vec<u8>>) {
    let samples: Vec<Vec<u8>> = vec![vec![0x44; 8], vec![0x55; 12]];
    // Major brand "dash": that is what the original's isDashFormat
    // checks (bytes 8..12), so the convert path accepts this file.
    let ftyp = bx(b"ftyp", b"dash\0\0\0\0isomiso6dash");
    // moov: trak (stsd only matters) + mvex/trex defaults zero.
    let mut trex_p = Vec::new();
    trex_p.extend_from_slice(&u32b(1));
    trex_p.extend_from_slice(&u32b(1));
    trex_p.extend_from_slice(&u32b(0));
    trex_p.extend_from_slice(&u32b(0));
    trex_p.extend_from_slice(&u32b(0));
    let trex = full_bx(b"trex", &trex_p);
    let mvex = bx(b"mvex", &trex);
    // Minimal trak for moov_first_track: mdia/mdhd + minf/stbl/stsd.
    let mut mdhd_p = Vec::new();
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&u32b(44100));
    mdhd_p.extend_from_slice(&u32b(0));
    mdhd_p.extend_from_slice(&[0x55, 0xc4]);
    mdhd_p.extend_from_slice(&[0, 0]);
    let mdhd = full_bx(b"mdhd", &mdhd_p);
    let mut hdlr_p = Vec::new();
    hdlr_p.extend_from_slice(&u32b(0));
    hdlr_p.extend_from_slice(b"soun");
    hdlr_p.extend_from_slice(&[0; 12]);
    let hdlr = full_bx(b"hdlr", &hdlr_p);
    let stbl = bx(b"stbl", &mp4a_stsd());
    let minf = bx(b"minf", &stbl);
    let mdia = bx(b"mdia", &[mdhd, hdlr, minf].concat());
    let trak = bx(b"trak", &mdia);
    let moov = bx(b"moov", &[trak, mvex].concat());
    // moof: mfhd + traf(tfhd flags 0, trun with data_offset+duration+size)
    let mfhd = full_bx(b"mfhd", &u32b(1));
    let mut tfhd_p = Vec::new();
    tfhd_p.extend_from_slice(&u32b(1));
    let tfhd = full_bx(b"tfhd", &tfhd_p);
    let mut trun_p = Vec::new();
    trun_p.extend_from_slice(&u32b(2)); // sample count
    trun_p.extend_from_slice(&u32b(0)); // data_offset (unused by the port)
    for s in &samples {
        trun_p.extend_from_slice(&u32b(1024));
        trun_p.extend_from_slice(&u32b(s.len() as u32));
    }
    // trun flags: version 0, flags 0x000301 (data-offset | duration | size)
    let mut trun_body = vec![0u8, 0x00, 0x03, 0x01];
    trun_body.extend_from_slice(&trun_p);
    let trun = bx(b"trun", &trun_body);
    let traf = bx(b"traf", &[tfhd, trun].concat());
    let moof = bx(b"moof", &[mfhd, traf].concat());
    let mdat = bx(b"mdat", &samples.concat());
    ([ftyp, moov, moof, mdat].concat(), samples)
}

#[test]
fn dash_detection() {
    // The original's definition (DASH2MPEG::isDashFormat @ 0x7cfa0,
    // decompiled in the REA audit): seek to offset 8, read 4 bytes,
    // strcasecmp(bytes, "dash") == 0 — the ftyp major brand decides.
    // A moof is neither required nor sufficient.
    //
    // Brand "dash" with no moof anywhere -> true.
    let dash_brand_only = bx(b"ftyp", b"dash\0\0\0\0dash");
    assert!(mp3cvt::is_dash_format(&dash_brand_only));
    // The brand comparison is case-insensitive (strcasecmp).
    let dash_upper = bx(b"ftyp", b"DASH\0\0\0\0DASH");
    assert!(mp3cvt::is_dash_format(&dash_upper));
    // The fragmented fixture (major brand "dash", moof present) -> true.
    let (fmp4, _) = make_fmp4();
    assert!(mp3cvt::is_dash_format(&fmp4));
    // The same fragmented file re-branded "isom" -> false, moof or not.
    let mut fmp4_isom = fmp4.clone();
    fmp4_isom[8..12].copy_from_slice(b"isom");
    assert!(!mp3cvt::is_dash_format(&fmp4_isom));
    // Plain M4A (major brand "M4A ") -> false.
    let (plain, _) = make_m4a();
    assert!(!mp3cvt::is_dash_format(&plain));
    // Too short to hold a major brand at bytes 8..12 -> false.
    assert!(!mp3cvt::is_dash_format(b"junk"));
    assert!(!mp3cvt::is_dash_format(b"\0\0\0\x08ftyp"));
}

#[test]
fn dash_convert_produces_parseable_plain_mp4() {
    let (fmp4, samples) = make_fmp4();
    let src = tmp_path("dash-in.mp4");
    let dst = tmp_path("dash-out.mp4");
    std::fs::write(&src, &fmp4).unwrap();
    let n = mp3cvt::convert_dash_to_mpeg(&src, &dst).expect("dash convert");
    assert_eq!(n, 2);
    let out = std::fs::read(&dst).unwrap();
    assert!(!mp3cvt::is_dash_format(&out));
    let parsed = mp3cvt::mp4::parse(&out).expect("output parses");
    let track = parsed.audio_track().expect("audio track");
    assert_eq!(track.samples.len(), 2);
    for (parsed_sample, raw) in track.samples.iter().zip(samples.iter()) {
        let start = parsed_sample.offset as usize;
        assert_eq!(
            &out[start..start + parsed_sample.size as usize],
            raw.as_slice()
        );
    }
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
}

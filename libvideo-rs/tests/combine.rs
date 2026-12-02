//! Integration tests: build tiny synthetic MP4 files (independent fixture
//! builder), combine them with the library, and verify the output by
//! re-parsing it and comparing every sample byte-for-byte.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use libvideo::{combine, combvideo, CombinListener, CombinTask, NoProgress};

// ---------- fixture builder (standard MP4 boxes, written from scratch) ----------

fn bx(typ: &str, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((content.len() + 8) as u32).to_be_bytes());
    out.extend_from_slice(typ.as_bytes());
    out.extend_from_slice(content);
    out
}
fn full(typ: &str, version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut c = vec![version];
    c.extend_from_slice(&(flags & 0xFF_FFFF).to_be_bytes()[1..]);
    c.extend_from_slice(body);
    bx(typ, &c)
}
fn u32b(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

fn stsd_video() -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(b"avc1");
    entry.extend_from_slice(&[0; 6]);
    entry.extend_from_slice(&1u16.to_be_bytes()); // data ref idx
    entry.extend_from_slice(&[0; 16]); // pre_defined/reserved
    entry.extend_from_slice(&320u16.to_be_bytes()); // width
    entry.extend_from_slice(&240u16.to_be_bytes()); // height
    entry.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // h res
    entry.extend_from_slice(&0x0048_0000u32.to_be_bytes()); // v res
    entry.extend_from_slice(&0u32.to_be_bytes());
    entry.extend_from_slice(&1u16.to_be_bytes()); // frame count
    entry.extend_from_slice(&[0; 32]); // compressor name
    entry.extend_from_slice(&0x0018u16.to_be_bytes()); // depth
    entry.extend_from_slice(&0xFFFFu16.to_be_bytes());
    let mut content = vec![0, 0, 0, 0];
    content.extend_from_slice(&1u32.to_be_bytes());
    content.extend_from_slice(&((entry.len() + 8) as u32).to_be_bytes());
    content.extend_from_slice(&entry);
    bx("stsd", &content)
}

fn stsd_audio() -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(b"mp4a");
    entry.extend_from_slice(&[0; 6]);
    entry.extend_from_slice(&1u16.to_be_bytes());
    entry.extend_from_slice(&[0; 8]);
    entry.extend_from_slice(&2u16.to_be_bytes()); // channels
    entry.extend_from_slice(&16u16.to_be_bytes()); // sample size
    entry.extend_from_slice(&[0; 4]);
    entry.extend_from_slice(&(44100u32 << 16).to_be_bytes()); // sample rate 16.16
    let mut content = vec![0, 0, 0, 0];
    content.extend_from_slice(&1u32.to_be_bytes());
    content.extend_from_slice(&((entry.len() + 8) as u32).to_be_bytes());
    content.extend_from_slice(&entry);
    bx("stsd", &content)
}

/// Build a one-track MP4. Layout: ftyp, mdat, moov (chunk offset known upfront).
fn make_mp4(
    kind: &str, // "vide" | "soun"
    timescale: u32,
    durations: &[u32],
    payloads: &[&[u8]],
    keyframes: Option<&[usize]>, // 0-based sample indices; None = all key
) -> Vec<u8> {
    let ftyp = bx("ftyp", b"isom\x00\x00\x02\x00isomiso2avc1mp41");
    let mut mdat_content = Vec::new();
    for p in payloads {
        mdat_content.extend_from_slice(p);
    }
    let chunk_offset = (ftyp.len() + 8) as u32;
    let mdat = bx("mdat", &mdat_content);

    let total_duration: u32 = durations.iter().sum();
    // mdhd
    let mut mdhd_body = vec![0, 0, 0, 0];
    mdhd_body.extend_from_slice(&u32b(0));
    mdhd_body.extend_from_slice(&u32b(0));
    mdhd_body.extend_from_slice(&u32b(timescale));
    mdhd_body.extend_from_slice(&u32b(total_duration));
    mdhd_body.extend_from_slice(&0x55C4u16.to_be_bytes()); // 'und' language
    mdhd_body.extend_from_slice(&0u16.to_be_bytes());
    let mdhd = bx("mdhd", &mdhd_body);
    // hdlr
    let mut hdlr_body = vec![0, 0, 0, 0, 0, 0, 0, 0];
    hdlr_body.extend_from_slice(kind.as_bytes());
    hdlr_body.extend_from_slice(&[0; 12]);
    hdlr_body.extend_from_slice(b"Handler\0");
    let hdlr = full("hdlr", 0, 0, &hdlr_body[4..]);
    // stbl
    let stsd = if kind == "vide" {
        stsd_video()
    } else {
        stsd_audio()
    };
    let mut stts_body = vec![0, 0, 0, 0];
    // durations are uniform in our fixtures except we still RLE properly
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for d in durations {
        match runs.last_mut() {
            Some((n, last)) if last == d => *n += 1,
            _ => runs.push((1, *d)),
        }
    }
    stts_body.extend_from_slice(&u32b(runs.len() as u32));
    for (n, d) in &runs {
        stts_body.extend_from_slice(&u32b(*n));
        stts_body.extend_from_slice(&u32b(*d));
    }
    let stts = bx("stts", &stts_body);
    let stss = keyframes.map(|keys| {
        let mut b = vec![0, 0, 0, 0];
        b.extend_from_slice(&u32b(keys.len() as u32));
        for k in keys {
            b.extend_from_slice(&u32b((k + 1) as u32));
        }
        bx("stss", &b)
    });
    let mut stsc_body = vec![0, 0, 0, 0];
    stsc_body.extend_from_slice(&u32b(1));
    stsc_body.extend_from_slice(&u32b(1));
    stsc_body.extend_from_slice(&u32b(payloads.len() as u32));
    stsc_body.extend_from_slice(&u32b(1));
    let stsc = bx("stsc", &stsc_body);
    let mut stsz_body = vec![0, 0, 0, 0];
    stsz_body.extend_from_slice(&u32b(0));
    stsz_body.extend_from_slice(&u32b(payloads.len() as u32));
    for p in payloads {
        stsz_body.extend_from_slice(&u32b(p.len() as u32));
    }
    let stsz = bx("stsz", &stsz_body);
    let mut stco_body = vec![0, 0, 0, 0];
    stco_body.extend_from_slice(&u32b(1));
    stco_body.extend_from_slice(&u32b(chunk_offset));
    let stco = bx("stco", &stco_body);
    let mut stbl_content = Vec::new();
    stbl_content.extend_from_slice(&stsd);
    stbl_content.extend_from_slice(&stts);
    if let Some(s) = &stss {
        stbl_content.extend_from_slice(s);
    }
    stbl_content.extend_from_slice(&stsc);
    stbl_content.extend_from_slice(&stsz);
    stbl_content.extend_from_slice(&stco);
    let stbl = bx("stbl", &stbl_content);
    let media_header = if kind == "vide" {
        full("vmhd", 0, 1, &[0, 0, 0, 0, 0, 0, 0, 0])
    } else {
        full("smhd", 0, 0, &[0, 0, 0, 0])
    };
    let mut dref_body = vec![0, 0, 0, 0];
    dref_body.extend_from_slice(&u32b(1));
    dref_body.extend_from_slice(&full("url ", 0, 1, &[]));
    let dinf = bx("dinf", &bx("dref", &dref_body));
    let mut minf_content = Vec::new();
    minf_content.extend_from_slice(&media_header);
    minf_content.extend_from_slice(&dinf);
    minf_content.extend_from_slice(&stbl);
    let minf = bx("minf", &minf_content);
    let mut mdia_content = Vec::new();
    mdia_content.extend_from_slice(&mdhd);
    mdia_content.extend_from_slice(&hdlr);
    mdia_content.extend_from_slice(&minf);
    let mdia = bx("mdia", &mdia_content);
    // tkhd
    let mut tkhd_body = vec![0, 0, 0, 7];
    tkhd_body.extend_from_slice(&u32b(0));
    tkhd_body.extend_from_slice(&u32b(0));
    tkhd_body.extend_from_slice(&u32b(1)); // track id
    tkhd_body.extend_from_slice(&u32b(0));
    tkhd_body.extend_from_slice(&u32b(total_duration / 9)); // movie-scale duration (approx, fixtures only)
    tkhd_body.extend_from_slice(&[0; 8]);
    tkhd_body.extend_from_slice(&[0; 8]);
    for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        tkhd_body.extend_from_slice(&u32b(m));
    }
    if kind == "vide" {
        tkhd_body.extend_from_slice(&u32b(320 << 16));
        tkhd_body.extend_from_slice(&u32b(240 << 16));
    } else {
        tkhd_body.extend_from_slice(&u32b(0));
        tkhd_body.extend_from_slice(&u32b(0));
    }
    let tkhd = bx("tkhd", &tkhd_body);
    let mut trak_content = Vec::new();
    trak_content.extend_from_slice(&tkhd);
    trak_content.extend_from_slice(&mdia);
    let trak = bx("trak", &trak_content);
    // mvhd
    let mut mvhd_body = vec![0, 0, 0, 0];
    mvhd_body.extend_from_slice(&u32b(0));
    mvhd_body.extend_from_slice(&u32b(0));
    mvhd_body.extend_from_slice(&u32b(1000));
    mvhd_body.extend_from_slice(&u32b(total_duration / 9));
    mvhd_body.extend_from_slice(&u32b(0x0001_0000));
    mvhd_body.extend_from_slice(&0x0100u16.to_be_bytes());
    mvhd_body.extend_from_slice(&[0; 10]);
    for m in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        mvhd_body.extend_from_slice(&u32b(m));
    }
    mvhd_body.extend_from_slice(&[0; 24]);
    mvhd_body.extend_from_slice(&u32b(2));
    let mvhd = bx("mvhd", &mvhd_body);
    let mut moov_content = Vec::new();
    moov_content.extend_from_slice(&mvhd);
    moov_content.extend_from_slice(&trak);
    let moov = bx("moov", &moov_content);

    let mut out = Vec::new();
    out.extend_from_slice(&ftyp);
    out.extend_from_slice(&mdat);
    out.extend_from_slice(&moov);
    out
}

// ---------- helpers ----------

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn tmpdir() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("libvideo-test-{}-{}", std::process::id(), n));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_video() -> Vec<u8> {
    // 6 frames @ 90000 Hz, 3000 units each (30 fps), frame 0 is the keyframe
    let payloads: Vec<&[u8]> = vec![
        b"V0-key", b"V1....", b"V2....", b"V3....", b"V4....", b"V5....",
    ];
    make_mp4("vide", 90_000, &[3000; 6], &payloads, Some(&[0]))
}
fn sample_audio() -> Vec<u8> {
    // 14 AAC frames @ 44100 Hz, 1024 units each
    let owned: Vec<Vec<u8>> = (0..14).map(|i| format!("A{:03}", i).into_bytes()).collect();
    let refs: Vec<&[u8]> = owned.iter().map(|v| v.as_slice()).collect();
    make_mp4("soun", 44_100, &[1024; 14], &refs, None)
}

// ---------- tests ----------

#[test]
fn combine_produces_valid_two_track_mp4() {
    let dir = tmpdir();
    let v = dir.join("video.mp4");
    let a = dir.join("audio.m4a");
    let out = dir.join("out.mp4");
    std::fs::write(&v, sample_video()).unwrap();
    std::fs::write(&a, sample_audio()).unwrap();

    let code = combvideo(&a, &v, &out);
    assert_eq!(code, 0, "combvideo should succeed");

    let probed = libvideo::probe(&out).expect("output must parse");
    let vt = probed.video_track().expect("video track");
    let at = probed.audio_track().expect("audio track");
    assert_eq!(vt.codec, "avc1");
    assert_eq!(at.codec, "mp4a");
    assert_eq!(vt.samples.len(), 6);
    assert_eq!(at.samples.len(), 14);
    assert_eq!(vt.samples[0].dts, 0);
    assert_eq!(vt.samples[1].dts, 3000);
    assert!(vt.samples[0].sync);
    assert!(!vt.samples[1].sync);

    // every output sample's bytes equal the corresponding input sample's bytes
    let out_bytes = std::fs::read(&out).unwrap();
    let v_bytes = sample_video();
    let a_bytes = sample_audio();
    let v_in = libvideo::probe(&v).unwrap();
    let a_in = libvideo::probe(&a).unwrap();
    for (o, i) in vt
        .samples
        .iter()
        .zip(v_in.video_track().unwrap().samples.iter())
    {
        assert_eq!(
            &out_bytes[o.offset as usize..(o.offset + o.size as u64) as usize],
            &v_bytes[i.offset as usize..(i.offset + i.size as u64) as usize],
        );
    }
    for (o, i) in at
        .samples
        .iter()
        .zip(a_in.audio_track().unwrap().samples.iter())
    {
        assert_eq!(
            &out_bytes[o.offset as usize..(o.offset + o.size as u64) as usize],
            &a_bytes[i.offset as usize..(i.offset + i.size as u64) as usize],
        );
    }
    // interleaving: first audio sample must sit between video frame writes
    // in file order the samples of both tracks are globally non-decreasing
    // in start time; check chunk offsets are increasing per track.
    for t in [vt, at] {
        let mut last = 0u64;
        for s in &t.samples {
            assert!(s.offset >= last);
            last = s.offset;
        }
    }
}

#[test]
fn error_codes_match_the_original() {
    let dir = tmpdir();
    let v = dir.join("video.mp4");
    let a = dir.join("audio.m4a");
    let out = dir.join("out.mp4");
    std::fs::write(&v, sample_video()).unwrap();
    std::fs::write(&a, sample_audio()).unwrap();

    // missing video -> -3, missing audio -> -2
    // (the Java constants are these signed values themselves)
    assert_eq!(combvideo(&a, &dir.join("nope.mp4"), &out), -3);
    assert_eq!(combvideo(&dir.join("nope.m4a"), &v, &out), -2);

    // garbage video -> -5, garbage audio -> -4
    let bad = dir.join("bad.mp4");
    std::fs::write(&bad, b"this is not an mp4 at all").unwrap();
    assert_eq!(combvideo(&a, &bad, &out), -5);
    assert_eq!(combvideo(&bad, &v, &out), -4);

    // typed API: code() is the signed code (the Java constant itself);
    // byte_code() is only its two's-complement byte (-4 & 0xFF = 252),
    // not a separate Java-side value.
    let err = combine(&bad, &v, &out, &mut NoProgress).unwrap_err();
    assert_eq!(err.code(), -4);
    assert_eq!(err.byte_code(), 252);
    assert_eq!(err.name(), "AUDIO_INPUT_FORMAT_ERROR");
}

struct Recorder {
    progress: Vec<(i32, i32)>,
    done: Vec<i32>,
}
impl CombinListener for Recorder {
    fn on_done(&mut self, code: i32) {
        self.done.push(code);
    }
    fn on_progress(&mut self, current: i32, total: i32) {
        self.progress.push((current, total));
    }
}

#[test]
fn combin_task_progress_and_done_like_the_original() {
    let dir = tmpdir();
    // 250 video frames -> progress at 100 and 200, total = 250
    let v_payloads: Vec<Vec<u8>> = (0..250)
        .map(|i| format!("V{:03}", i).into_bytes())
        .collect();
    let v_refs: Vec<&[u8]> = v_payloads.iter().map(|p| p.as_slice()).collect();
    let video = make_mp4("vide", 90_000, &[3000; 250], &v_refs, Some(&[0]));
    let a_payloads: Vec<Vec<u8>> = (0..500)
        .map(|i| format!("A{:03}", i).into_bytes())
        .collect();
    let a_refs: Vec<&[u8]> = a_payloads.iter().map(|p| p.as_slice()).collect();
    let audio = make_mp4("soun", 44_100, &[1024; 500], &a_refs, None);

    let v = dir.join("video.mp4");
    let a = dir.join("audio.m4a");
    let out = dir.join("out.mp4");
    std::fs::write(&v, video).unwrap();
    std::fs::write(&a, audio).unwrap();

    let rec = Recorder {
        progress: Vec::new(),
        done: Vec::new(),
    };
    // CombinTask::run borrows the listener through the task; use a raw
    // shared recorder via a wrapper.
    struct Shared(std::sync::Arc<std::sync::Mutex<Recorder>>);
    impl CombinListener for Shared {
        fn on_done(&mut self, code: i32) {
            self.0.lock().unwrap().on_done(code);
        }
        fn on_progress(&mut self, current: i32, total: i32) {
            self.0.lock().unwrap().on_progress(current, total);
        }
    }
    let shared = std::sync::Arc::new(std::sync::Mutex::new(rec));
    let mut task = CombinTask::new(
        a.to_string_lossy(),
        v.to_string_lossy(),
        out.to_string_lossy(),
    );
    task.set_listener(Box::new(Shared(shared.clone())));
    let code = task.run();
    assert_eq!(code, 0);
    let rec = shared.lock().unwrap();
    assert_eq!(rec.done, vec![0]);
    assert_eq!(rec.progress, vec![(100, 250), (200, 250)]);
    assert!(CombinTask::is_supported());
}

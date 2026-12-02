//! The M4A -> MP3 conversion pipeline, mirroring the recovered flow of
//! `Java_com_snaptube_taskManager_M4a2Mp3Task_convertM4aToMp3`
//! (`(JLjava/lang/String;Ljava/lang/String;I)Z`):
//!
//! 1. The JNI entry extracts the two path strings and the bitrate and
//!    calls the process-wide `transcode::Transcode` singleton's
//!    `trans(token, src, dst, bitrate)`, returning its `bool` result.
//! 2. `trans` copies the paths into a `ConvertParams` (each path buffer
//!    is `0x208` = 520 bytes) and **clamps the bitrate**: the value is
//!    kept only when `(bitrate - 8)` unsigned is `< 0x139`, i.e.
//!    `8..=320`; otherwise the default **128** is used.
//! 3. The params form of `trans` opens the source and checks bytes
//!    4..8 for `"ftyp"`. Open failure reports callback code `1` (with
//!    the fopen errno); a non-`ftyp` file reports callback code `10`.
//!    MP4 inputs go to `transcodeMP4file`, which decodes AAC on one
//!    thread (FAAD2 in the original) and encodes MP3 on another
//!    (Shine in the original), reporting progress and a completion
//!    record of decode/encode error codes, time cost, cancellation,
//!    audio duration and fopen errno.
//!
//! The codec cores sit behind the [`AacDecoder`] / [`Mp3Encoder`]
//! traits. This crate ships real pure-Rust implementations —
//! [`crate::aac::LcAacDecoder`] (an AAC-LC decoder in the FAAD2 role)
//! and [`crate::mp3enc::ShineMp3Encoder`] (an MPEG-1 Layer III encoder
//! in the Shine role) — and [`convert_m4a_to_mp3`] runs the pipeline
//! with them end to end. The traits remain so other codec
//! implementations can be substituted in tests or experiments.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::error::{CvtResult, Error};
use crate::mp4;

/// Java's `M4a2Mp3Task.MP3_PREFER_BITRATE` — the Java layer's
/// preferred MP3 bitrate (kbps), declared
/// `public static final int` (access flags `0x19`).
///
/// **Value recovered 2026-12-02** from `classes5.dex`: in class
/// `Lcom/snaptube/taskManager/M4a2Mp3Task;` the field (field_ids
/// index 7087, type `I`) is the second entry of the class's
/// `static_values` encoded array (`static_values_off` 7969481,
/// count 2, in field-index order after `LIB_NAME`); its
/// `encoded_value` is type `0x04` (INT), `arg = 1`, payload bytes
/// `80 00` little-endian = **128**. (A `static final int` is inlined
/// by the compiler at use sites, so no `sget` of the field survives
/// in the DEX — the `static_values` entry is the definition.)
///
/// It is numerically equal to [`DEFAULT_BITRATE_KBPS`] but is a
/// distinct constant: this one is the Java task's preference, the
/// other is the native clamp's fallback.
pub const MP3_PREFER_BITRATE: i32 = 128;

/// Default MP3 bitrate (kbps) in the original, and the fallback used
/// whenever the requested bitrate is outside the accepted range.
pub const DEFAULT_BITRATE_KBPS: i32 = 128;
/// Lowest accepted bitrate (kbps), recovered from the clamp in
/// `Transcode::trans(long, char*, char*, int)`.
pub const MIN_BITRATE_KBPS: i32 = 8;
/// Highest accepted bitrate (kbps): `8 + 0x139 - 1 = 320`.
pub const MAX_BITRATE_KBPS: i32 = 320;

/// The original's bitrate rule: keep `bitrate` when
/// `(bitrate - 8) as u32 <= 0x138` (i.e. `8..=320`), else use 128.
pub fn clamp_bitrate(bitrate: i32) -> i32 {
    if (MIN_BITRATE_KBPS..=MAX_BITRATE_KBPS).contains(&bitrate) {
        bitrate
    } else {
        DEFAULT_BITRATE_KBPS
    }
}

/// An AAC decoder: turns one raw AAC frame (one MP4 sample, ADTS-less,
/// configured by the track's AudioSpecificConfig) into interleaved
/// `i16` PCM. This is the FAAD2 (`NeAACDec*`) boundary of the original.
pub trait AacDecoder {
    /// Configure from the track's AudioSpecificConfig, sample rate and
    /// channel count, before the first frame is decoded.
    fn configure(&mut self, asc: &[u8], sample_rate: u32, channels: u16) -> CvtResult<()>;
    /// Decode one AAC frame into interleaved PCM samples.
    fn decode_frame(&mut self, frame: &[u8]) -> CvtResult<Vec<i16>>;
}

/// An MP3 encoder: turns interleaved `i16` PCM into MP3 bytes.
/// This is the Shine (`shine_*`) boundary of the original.
pub trait Mp3Encoder {
    /// Configure for the given PCM sample rate, channel count and
    /// target bitrate (kbps, already clamped by [`clamp_bitrate`]).
    fn configure(&mut self, sample_rate: u32, channels: u16, bitrate_kbps: i32) -> CvtResult<()>;
    /// Encode a chunk of interleaved PCM; returns MP3 bytes (may be
    /// empty when the encoder is buffering internally).
    fn encode(&mut self, pcm: &[i16]) -> CvtResult<Vec<u8>>;
    /// Flush any buffered audio at end of stream; returns final bytes.
    fn flush(&mut self) -> CvtResult<Vec<u8>>;
}

/// Progress sink, mirroring `M4a2Mp3Task.onConvertProgress(I)V`.
/// The integer is a percentage (0..=100) in this port; the original's
/// exact progress unit was not recovered from the binary (see README).
pub trait ProgressListener {
    fn on_progress(&mut self, percent: i32);
}

/// A listener that ignores progress.
pub struct NoProgress;
impl ProgressListener for NoProgress {
    fn on_progress(&mut self, _percent: i32) {}
}

/// Outcome of a successful conversion.
#[derive(Debug, Clone, PartialEq)]
pub struct ConvertReport {
    /// The bitrate actually used (after the original's clamp).
    pub bitrate_kbps: i32,
    /// AAC frames decoded / encoded.
    pub frames: usize,
    /// PCM samples (per channel) produced by the decoder.
    pub pcm_samples_per_channel: u64,
    /// MP3 bytes written to the output file.
    pub mp3_bytes: u64,
    /// Audio duration in seconds, from the track's sample table.
    pub duration_secs: f64,
}

// ---------- cancellation token registry (cancelConvert) ----------

fn registry() -> &'static Mutex<HashMap<i64, Arc<AtomicBool>>> {
    static REG: OnceLock<Mutex<HashMap<i64, Arc<AtomicBool>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn token_flag(token: i64) -> Arc<AtomicBool> {
    let mut map = registry().lock().unwrap_or_else(|p| p.into_inner());
    map.entry(token)
        .or_insert_with(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

/// Mirror of `cancelConvert(J)V`: the JNI body is a 20-byte tail call
/// to `Transcode::cancel(token, false)`. Marks the token cancelled;
/// a running [`convert_with_codecs`] for that token then stops with
/// [`Error::Cancelled`]. Cancelling an unknown token is a no-op in
/// observable behaviour (it records the flag, as the original records
/// the token in its singleton).
pub fn cancel_convert(token: i64) {
    token_flag(token).store(true, Ordering::SeqCst);
}

/// True when `cancel_convert` has been called for this token.
pub fn is_cancelled(token: i64) -> bool {
    let map = registry().lock().unwrap_or_else(|p| p.into_inner());
    map.get(&token)
        .map(|f| f.load(Ordering::SeqCst))
        .unwrap_or(false)
}

/// Clear a token's cancelled flag (a fresh task reusing a token).
pub fn reset_token(token: i64) {
    token_flag(token).store(false, Ordering::SeqCst);
}

// ---------- the pipeline ----------

/// Full pipeline with caller-supplied codec implementations.
///
/// Validates the input exactly as far as the original's pre-codec
/// stages are recovered (open -> `ftyp` check -> MP4 parse -> AAC
/// track selection), then runs decode -> encode over every sample,
/// honouring the token's cancellation flag and reporting percentage
/// progress. The output file is created only once encoding actually
/// starts, and is removed again if the conversion fails or is
/// cancelled, so a failed run never leaves a plausible-looking MP3.
pub fn convert_with_codecs(
    token: i64,
    src: &Path,
    dst: &Path,
    bitrate_kbps: i32,
    decoder: &mut dyn AacDecoder,
    encoder: &mut dyn Mp3Encoder,
    progress: &mut dyn ProgressListener,
) -> CvtResult<ConvertReport> {
    let bitrate = clamp_bitrate(bitrate_kbps);
    let data = std::fs::read(src).map_err(|e| Error::Io(format!("{}: {e}", src.display())))?;
    if !mp4::starts_with_ftyp(&data) {
        return Err(Error::NotMp4);
    }
    let file = mp4::parse(&data)?;
    let track = match file.aac_track() {
        Some(t) => t.clone(),
        None => match file.audio_track() {
            Some(t) => return Err(Error::UnsupportedCodec(t.codec.clone())),
            None => return Err(Error::NoAacTrack),
        },
    };
    decoder.configure(&track.audio_specific_config, track.sample_rate, track.channels)?;
    encoder.configure(track.sample_rate, track.channels, bitrate)?;

    let mut out = std::io::BufWriter::new(
        std::fs::File::create(dst).map_err(|e| Error::Io(format!("{}: {e}", dst.display())))?,
    );
    let result = run_encode_loop(
        token, &data, &track, decoder, encoder, progress, &mut out,
    );
    match result {
        Ok((frames, pcm_per_channel, mp3_bytes)) => Ok(ConvertReport {
            bitrate_kbps: bitrate,
            frames,
            pcm_samples_per_channel: pcm_per_channel,
            mp3_bytes,
            duration_secs: track.duration_secs(),
        }),
        Err(e) => {
            drop(out);
            let _ = std::fs::remove_file(dst);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_encode_loop(
    token: i64,
    data: &[u8],
    track: &mp4::Track,
    decoder: &mut dyn AacDecoder,
    encoder: &mut dyn Mp3Encoder,
    progress: &mut dyn ProgressListener,
    out: &mut dyn std::io::Write,
) -> CvtResult<(usize, u64, u64)> {
    let total = track.samples.len();
    let channels = track.channels.max(1) as u64;
    let mut pcm_per_channel: u64 = 0;
    let mut mp3_bytes: u64 = 0;
    for (i, s) in track.samples.iter().enumerate() {
        if is_cancelled(token) {
            return Err(Error::Cancelled);
        }
        let start = s.offset as usize;
        let end = start.saturating_add(s.size as usize);
        if end > data.len() {
            return Err(Error::Parse("sample extends past end of file".into()));
        }
        let pcm = decoder.decode_frame(&data[start..end])?;
        pcm_per_channel += pcm.len() as u64 / channels;
        let encoded = encoder.encode(&pcm)?;
        out.write_all(&encoded)
            .map_err(|e| Error::Io(e.to_string()))?;
        mp3_bytes += encoded.len() as u64;
        if total > 0 {
            progress.on_progress(((i + 1) * 100 / total) as i32);
        }
    }
    let tail = encoder.flush()?;
    out.write_all(&tail).map_err(|e| Error::Io(e.to_string()))?;
    mp3_bytes += tail.len() as u64;
    out.flush().map_err(|e| Error::Io(e.to_string()))?;
    Ok((total, pcm_per_channel, mp3_bytes))
}

/// The JNI-mirror entry point:
/// `convertM4aToMp3(JLjava/lang/String;Ljava/lang/String;I)Z`.
///
/// Runs the full pipeline with the crate's real codecs
/// ([`crate::aac::LcAacDecoder`] + [`crate::mp3enc::ShineMp3Encoder`])
/// and returns whether the conversion succeeded; on any failure the
/// partial output file is removed by the pipeline and this returns
/// `false`.
pub fn convert_m4a_to_mp3(token: i64, src: &Path, dst: &Path, bitrate_kbps: i32) -> bool {
    let mut dec = crate::aac::LcAacDecoder::new();
    let mut enc = crate::mp3enc::ShineMp3Encoder::new();
    let mut no_progress = NoProgress;
    convert_with_codecs(token, src, dst, bitrate_kbps, &mut dec, &mut enc, &mut no_progress).is_ok()
}

/// The typed pre-codec validation half of the pipeline, exposed for
/// diagnostics: opens the file, performs the `ftyp` check, parses the
/// MP4 and selects the AAC track. This is as far as the original gets
/// before its decode thread starts.
pub fn probe_convertible(src: &Path) -> CvtResult<mp4::Track> {
    let data = std::fs::read(src).map_err(|e| Error::Io(format!("{}: {e}", src.display())))?;
    if !mp4::starts_with_ftyp(&data) {
        return Err(Error::NotMp4);
    }
    let file = mp4::parse(&data)?;
    match file.aac_track() {
        Some(t) => Ok(t.clone()),
        None => match file.audio_track() {
            Some(t) => Err(Error::UnsupportedCodec(t.codec.clone())),
            None => Err(Error::NoAacTrack),
        },
    }
}

/// Listener of the Java task, `M4a2Mp3Task$a`:
/// `a(Z)V` = finished (success flag), `b(I)V` = progress.
pub trait M4a2Mp3Listener {
    fn on_complete(&mut self, success: bool);
    fn on_progress(&mut self, percent: i32);
}

/// Rust mirror of `com.snaptube.taskManager.M4a2Mp3Task`.
pub struct M4a2Mp3Task {
    token: i64,
    m4a_file_path: String,
    mp3_file_path: String,
    bitrate: i32,
    listener: Option<Box<dyn M4a2Mp3Listener>>,
}

impl M4a2Mp3Task {
    /// Mirror of the Java `public static final int
    /// MP3_PREFER_BITRATE` field (value recovered from
    /// `classes5.dex`; see [`MP3_PREFER_BITRATE`]).
    pub const PREFER_BITRATE: i32 = MP3_PREFER_BITRATE;

    /// Constructor argument order matches the Java constructor
    /// `(Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)V` —
    /// the fourth Java argument is a `referer` string whose native use
    /// was not recovered; it is accepted and not stored.
    pub fn new(
        token: i64,
        m4a_file_path: impl Into<String>,
        mp3_file_path: impl Into<String>,
        bitrate: i32,
        _referer: impl Into<String>,
    ) -> Self {
        M4a2Mp3Task {
            token,
            m4a_file_path: m4a_file_path.into(),
            mp3_file_path: mp3_file_path.into(),
            bitrate,
            listener: None,
        }
    }

    pub fn set_listener(&mut self, listener: Box<dyn M4a2Mp3Listener>) {
        self.listener = Some(listener);
    }

    /// The original's `isSupported()`: true when the native library loaded.
    /// This port is pure Rust, so it is always supported.
    pub fn is_supported() -> bool {
        true
    }

    /// `cancel()` in the original: forwards to `cancelConvert(token)`.
    pub fn cancel(&self) {
        cancel_convert(self.token);
    }

    /// `run()` in the original: performs the conversion and reports the
    /// boolean result to the listener's `on_complete` (`a(Z)V`).
    /// Returns the same boolean.
    pub fn run(&mut self) -> bool {
        reset_token(self.token);
        let ok = convert_m4a_to_mp3(
            self.token,
            Path::new(&self.m4a_file_path),
            Path::new(&self.mp3_file_path),
            self.bitrate,
        );
        if let Some(l) = self.listener.as_mut() {
            l.on_complete(ok);
        }
        ok
    }
}

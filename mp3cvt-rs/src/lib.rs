#![forbid(unsafe_code)]
//! # mp3cvt-rs
//!
//! A pure-Rust, zero-dependency port of SnapTube's **`libmp3cvt.so`**
//! (699,864 bytes, arm64, from SnapTube 7.69.1) — the native library
//! behind `com.snaptube.taskManager.M4a2Mp3Task` and
//! `com.snaptube.taskManager.M4ANativeLib`.
//!
//! Reverse-engineered statically (ELF census, Capstone disassembly of
//! the JNI entries, and a DEX parse of `classes5.dex`); nothing was
//! executed. See the crate `README.md` for the full RE notes.
//!
//! ## What the original is
//!
//! Not FFmpeg and not LAME. The binary statically links:
//! - **FAAD2** — AAC decoding (`NeAACDec*`, `faad_*`, SBR/PS support),
//! - **Shine** — fixed-point MP3 encoding (`shine_*`; LAME-derived
//!   lineage, but the Shine codebase, not `lame_*`),
//! - **mp4ff** (the FAAD2 project's MP4 library) plus a small C++
//!   layer (`transcode::Transcode`, `M4AMeta`, `DASH2MPEG`, and
//!   `SttsBox`/`StszBox`/`StcoBox`/`StscBox`/`FtypBox` box classes).
//!
//! ## What this port covers
//!
//! - The conversion-pipeline API with the recovered semantics:
//!   bitrate clamp (`8..=320`, default 128), the `ftyp` gate
//!   (callback codes 1 = open failure, 10 = not MP4), token-based
//!   cancellation, and the task/listener shapes of the Java side.
//! - MP4/M4A parsing: sample tables, the `mp4a`/`esds`
//!   AudioSpecificConfig, and `meta/ilst` metadata incl. lyrics.
//! - DASH (fragmented MP4) detection and combining to a plain MP4.
//! - **Real codecs, in pure Rust**: [`aac::LcAacDecoder`] — an AAC-LC
//!   decoder (Huffman spectral decoding, IMDCT with sine/KBD windows,
//!   TNS, PNS, MS/intensity joint stereo) covering the FAAD2 role for
//!   LC streams — and [`mp3enc::ShineMp3Encoder`] — a Shine-style
//!   MPEG-1 Layer III encoder (polyphase filterbank, MDCT, Huffman
//!   coding) covering the Shine role. [`convert::convert_m4a_to_mp3`]
//!   runs them end to end.
//!
//! ## What it deliberately does NOT cover
//!
//! HE-AAC (SBR/PS) is not decoded — only the AAC-LC core. The M4A
//! metadata *write* path of `M4ANativeLib` (which round-trips through
//! Android `MediaMetadataCompat` and bitmap cover art) is likewise
//! not ported — metadata is read-only here. See README.

pub mod aac;
pub mod aac_tables;
pub mod convert;
pub mod dash;
pub mod error;
pub mod mp3_tables;
pub mod mp3enc;
pub mod mp4;

pub use aac::{decode_adts_stream, LcAacDecoder};
pub use mp3enc::ShineMp3Encoder;

pub use convert::{
    clamp_bitrate, convert_m4a_to_mp3, convert_with_codecs, is_cancelled, probe_convertible,
    AacDecoder, ConvertReport, M4a2Mp3Listener, M4a2Mp3Task, Mp3Encoder, NoProgress,
    ProgressListener, DEFAULT_BITRATE_KBPS, MAX_BITRATE_KBPS, MIN_BITRATE_KBPS,
    MP3_PREFER_BITRATE,
};
pub use dash::{convert_dash_to_mpeg, is_dash_format, is_dash_format_path, DashConvertResult};
pub use error::{CvtResult, Error};
pub use mp4::{MetaValue, Mp4File, Sample, Track, TrackKind};

use std::path::Path;

/// Mirror of `M4ANativeLib.readM4aMetadata`'s data half: parse a file
/// and return its `ilst` metadata items (title/artist/album/lyrics/
/// cover bytes) without any Android `MediaMetadataCompat` involved.
pub fn read_m4a_metadata(path: &Path) -> CvtResult<Vec<(String, MetaValue)>> {
    let data = std::fs::read(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    Ok(mp4::parse(&data)?.metadata)
}

/// Mirror of `M4ANativeLib.readM4aLyrics`'s data half: the `©lyr`
/// metadata item as text, if the file carries one.
///
/// Note: in the 7.69.1 DEX, no `native` method declaration matching
/// the `readM4aLyrics` / `writeM4aLyrics` JNI exports was found (see
/// README) — the exports exist in the `.so`, the declarations do not
/// appear in `classes5.dex`. Lyrics in practice ride inside the
/// metadata path.
pub fn read_m4a_lyrics(path: &Path) -> CvtResult<Option<String>> {
    let data = std::fs::read(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    let file = mp4::parse(&data)?;
    Ok(file.lyrics().map(|s| s.to_string()))
}

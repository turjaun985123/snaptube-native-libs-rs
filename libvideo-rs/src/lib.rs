#![forbid(unsafe_code)]
//! # libvideo-rs
//!
//! A pure-Rust, zero-dependency port of SnapTube's `libvideo_v1.so` — the
//! tiny native library (one JNI function, `CombinTask.combvideo`) that the
//! Android app uses to merge a separately downloaded video file and audio
//! file into a single MP4 **without an FFmpeg binary**.
//!
//! The original is a trimmed, statically linked FFmpeg `n2.5.11` whose only
//! app function is the classic `remuxing.c` algorithm: open both inputs,
//! copy the first video + first audio stream's codec config, interleave
//! packets by timestamp (`av_compare_ts`), rescale timestamps
//! (`av_rescale_q_rnd`, flags `0x2005`), write the trailer. No decoding,
//! no encoding — stream copy only. This crate reproduces that algorithm,
//! its progress protocol, and its exact result codes in safe Rust.
//!
//! ## Quick start
//! ```no_run
//! use std::path::Path;
//! // Same call shape as the Java original:
//! //   new CombinTask(audioFilePath, videoFilePath, outputFilePath).run()
//! let code = libvideo::combvideo(
//!     Path::new("audio.m4a"),
//!     Path::new("video.mp4"),
//!     Path::new("movie.mp4"),
//! );
//! assert_eq!(code, 0); // COMB_SUCCESS
//! ```
//!
//! ## Scope
//! Inputs may be MP4-family files (the pipeline's actual inputs: an
//! `.mp4` video-only file, typically `avc1`, and an `.m4a` audio-only
//! file, typically `mp4a`/AAC) **or WebM files** (VP9 or VP8 video +
//! Opus audio; see [`webm`]) — either input may use either container,
//! and a single WebM carrying both tracks may be passed as both inputs.
//! The output is always MP4 — the same subset `CombinTask` is used for
//! in the app. Fragmented MP4 is rejected. Sample data is streamed
//! through the file, never re-encoded.

pub mod error;
pub mod mp4;
pub mod mux;
pub mod rescale;
pub mod webm;

pub use error::{CombResult, Error};
pub use mp4::{Mp4File, Sample, Track, TrackKind};
pub use mux::{combine, NoProgress, ProgressListener};

use std::path::Path;

/// The listener interface of the original, `CombinTask$a`:
/// `a(I)V` = finished with a result code, `b(II)V` = progress.
pub trait CombinListener {
    /// Called once when the task finishes, with the result code
    /// (`0` = success; negative = stage error; `-1` = unexpected panic,
    /// the original's `COMB_NATIVE_CRASH` path).
    fn on_done(&mut self, code: i32);
    /// Progress: `(video packets written, estimated total frames)`,
    /// fired every 100 video packets, like the original's `onProgress`.
    fn on_progress(&mut self, current: i32, total: i32);
}

/// Rust mirror of `com.snaptube.taskManager.CombinTask`.
pub struct CombinTask {
    audio_file_path: String,
    video_file_path: String,
    output_file_path: String,
    listener: Option<Box<dyn CombinListener>>,
}

impl CombinTask {
    /// Argument order matches the Java constructor:
    /// `(audioFilePath, videoFilePath, outputFilePath)`.
    pub fn new(
        audio_file_path: impl Into<String>,
        video_file_path: impl Into<String>,
        output_file_path: impl Into<String>,
    ) -> Self {
        CombinTask {
            audio_file_path: audio_file_path.into(),
            video_file_path: video_file_path.into(),
            output_file_path: output_file_path.into(),
            listener: None,
        }
    }

    /// `setListener(CombinTask$a)` in the original.
    pub fn set_listener(&mut self, listener: Box<dyn CombinListener>) {
        self.listener = Some(listener);
    }

    /// The original's `isSupported()`: the native library either loaded or
    /// it didn't. This port is pure Rust, so it is always supported.
    pub fn is_supported() -> bool {
        true
    }

    /// `run()` in the original: calls the native function under the class
    /// monitor, reports the result code to the listener's `on_done`, and
    /// converts any unexpected failure into `-1` (`COMB_NATIVE_CRASH`).
    /// Returns the result code as well.
    pub fn run(&mut self) -> i32 {
        struct Forward<'a> {
            listener: &'a mut Option<Box<dyn CombinListener>>,
        }
        impl ProgressListener for Forward<'_> {
            fn on_progress(&mut self, current: i32, total: i32) {
                if let Some(l) = self.listener.as_mut() {
                    l.on_progress(current, total);
                }
            }
        }
        let mut fwd = Forward {
            listener: &mut self.listener,
        };
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match combine(
                Path::new(&self.audio_file_path),
                Path::new(&self.video_file_path),
                Path::new(&self.output_file_path),
                &mut fwd,
            ) {
                Ok(()) => 0,
                Err(e) => e.code(),
            }
        }))
        .unwrap_or(-1);
        if let Some(l) = self.listener.as_mut() {
            l.on_done(code);
        }
        code
    }
}

/// The native function's Rust twin: `combvideo(audio, video, output) -> int`.
///
/// Returns `0` on success or the original's negative stage code
/// (see [`error`]). Never panics — unexpected internal failures return
/// `-1`, mirroring the Java wrapper's exception path.
pub fn combvideo(audio_path: &Path, video_path: &Path, output_path: &Path) -> i32 {
    let mut no_progress = NoProgress;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match combine(audio_path, video_path, output_path, &mut no_progress) {
            Ok(()) => 0,
            Err(e) => e.code(),
        }
    }))
    .unwrap_or(-1)
}

/// Inspect an MP4 or WebM file (tracks + sample tables) without
/// modifying it — the diagnostic half of the library, equivalent to
/// running `avformat_find_stream_info` and reading the stream tables.
/// The container is chosen by the file's magic bytes, not its name.
pub fn probe(path: &Path) -> CombResult<Mp4File> {
    let data = std::fs::read(path)
        .map_err(|e| error::Error::new(-3, format!("{}: {}", path.display(), e)))?;
    let parsed = if webm::is_webm(&data) {
        webm::parse(&data)
    } else {
        mp4::parse(&data)
    };
    parsed.map_err(|e| error::Error::new(-5, e.to_string()))
}

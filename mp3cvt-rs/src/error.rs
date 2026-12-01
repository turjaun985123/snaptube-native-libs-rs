//! Error type for the conversion pipeline.
//!
//! Two numeric codes are recovered from the original binary (see README):
//! in `transcode::Transcode::trans(long, _tagConvertParams*)` the
//! completion callback is invoked with a first argument of `1` when the
//! input file cannot be opened (with the `fopen` errno passed separately),
//! and `10` when the input does not start with an `ftyp` box (i.e. it is
//! not an MP4-family file). Those two values are exposed as
//! [`Error::callback_code`] where applicable. All other failure kinds in
//! this port are typed variants only — the original's full numeric error
//! table was **not** recovered, and none is invented here.

use std::fmt;

/// Result alias for this crate.
pub type CvtResult<T> = Result<T, Error>;

/// Failures of the conversion / parsing pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input (or output) file could not be opened / read / written.
    /// Mirrors the original's callback code `1` (open failure, with errno).
    Io(String),
    /// The input does not begin (after its size field) with an `ftyp`
    /// box, so it is not an MP4-family file.
    /// Mirrors the original's callback code `10`.
    NotMp4,
    /// The file parsed as MP4 but its box/sample tables are malformed.
    Parse(String),
    /// No AAC audio track (`mp4a`) was found in the input.
    NoAacTrack,
    /// The input uses a codec this pipeline does not handle
    /// (the original logs `Error: not support aac` for non-AAC input).
    UnsupportedCodec(String),
    /// The codec core itself (AAC decoding / MP3 encoding) is out of
    /// scope for this port and no codec implementation was supplied
    /// through the [`crate::convert::AacDecoder`] /
    /// [`crate::convert::Mp3Encoder`] traits. Returned instead of ever
    /// fabricating encoded output.
    CodecOutOfScope,
    /// The conversion was cancelled via its token
    /// (`M4a2Mp3Task.cancelConvert(J)V` in the original).
    Cancelled,
}

impl Error {
    /// The original's completion-callback code, where one was recovered
    /// from the binary: `1` for open failure, `10` for non-MP4 input.
    /// `None` for every other failure (no code was recovered for them).
    pub fn callback_code(&self) -> Option<i32> {
        match self {
            Error::Io(_) => Some(1),
            Error::NotMp4 => Some(10),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(m) => write!(f, "i/o error: {m}"),
            Error::NotMp4 => write!(f, "not an MP4 file (no ftyp box)"),
            Error::Parse(m) => write!(f, "mp4 parse error: {m}"),
            Error::NoAacTrack => write!(f, "no AAC (mp4a) audio track found"),
            Error::UnsupportedCodec(c) => write!(f, "unsupported codec: {c}"),
            Error::CodecOutOfScope => write!(
                f,
                "codec core out of scope: supply an AacDecoder and Mp3Encoder implementation"
            ),
            Error::Cancelled => write!(f, "conversion cancelled"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

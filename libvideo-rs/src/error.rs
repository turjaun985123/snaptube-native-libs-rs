//! Error type with the **exact** result codes of the original
//! `com.snaptube.taskManager.CombinTask` / native `combvideo`.
//!
//! The JNI function returns small negative numbers, and the Java side
//! declares its constants as those signed values themselves (`-12..-1`,
//! plus `COMB_SUCCESS 0` and `COMB_NATIVE_CRASH -1`) — verified by JADX's
//! DEX static-value decoding (an earlier unsigned reading, 244..255, came
//! from androguard's `get_init_value()` not sign-extending). Two views are
//! exposed: [`Error::code`] (the signed code, identical on the native and
//! Java sides) and [`Error::byte_code`] (the two's-complement byte of the
//! code, `code & 0xFF` — a byte representation, *not* the Java constant).
//!
//! One deliberate fix versus the original: the native build never returns
//! `-11` (`WRITE_PACKET_ERROR`) — a packet-write failure is silently masked
//! by the trailer result. This port returns `-11` properly.

use std::fmt;

/// Result of a combine operation.
pub type CombResult<T> = Result<T, Error>;

/// A combine failure, carrying the original's result code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    code: i32,
    message: String,
}

impl Error {
    pub(crate) fn new(code: i32, message: impl Into<String>) -> Self {
        Error {
            code,
            message: message.into(),
        }
    }

    /// Negative code exactly as the native `combvideo` returns it
    /// (`0` is success and never appears on an `Error`).
    pub fn code(&self) -> i32 {
        self.code
    }

    /// The two's-complement byte of the code: `code & 0xFF`
    /// (e.g. `-3` → `253`). This is a byte representation of the signed
    /// code, **not** the Java-side constant value — the Java constants
    /// are the signed codes themselves (see the module docs).
    pub fn byte_code(&self) -> u8 {
        (self.code & 0xFF) as u8
    }

    /// Human-readable stage name, matching the Java constant names.
    pub fn name(&self) -> &'static str {
        match self.code {
            -1 => "COMB_NATIVE_CRASH",
            -2 => "AUDIO_INPUTFILE_OPEN_ERROR",
            -3 => "VIDEO_INPUTFILE_OPEN_ERROR",
            -4 => "AUDIO_INPUT_FORMAT_ERROR",
            -5 => "VIDEO_INPUT_FORMAT_ERROR",
            -6 => "ALLOC_CONTEXT_ERROR",
            -7 => "ALLOC_STREAM_ERROR",
            -8 => "COPY_CONTEXT_ERROR",
            -9 => "CREATE_FILE_ERROR",
            -10 => "WRITE_HEADER_ERROR",
            -11 => "WRITE_PACKET_ERROR",
            -12 => "WRITE_TRAILER_ERROR",
            _ => "UNKNOWN",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.name(), self.code, self.message)
    }
}

impl std::error::Error for Error {}

/// Named constructors, one per stage of the original pipeline.
pub(crate) mod codes {
    use super::Error;

    pub fn audio_open(msg: impl Into<String>) -> Error {
        Error::new(-2, msg)
    }
    pub fn video_open(msg: impl Into<String>) -> Error {
        Error::new(-3, msg)
    }
    pub fn audio_format(msg: impl Into<String>) -> Error {
        Error::new(-4, msg)
    }
    pub fn video_format(msg: impl Into<String>) -> Error {
        Error::new(-5, msg)
    }
    pub fn alloc_context(msg: impl Into<String>) -> Error {
        Error::new(-6, msg)
    }
    pub fn alloc_stream(msg: impl Into<String>) -> Error {
        Error::new(-7, msg)
    }
    pub fn copy_context(msg: impl Into<String>) -> Error {
        Error::new(-8, msg)
    }
    pub fn create_file(msg: impl Into<String>) -> Error {
        Error::new(-9, msg)
    }
    pub fn write_header(msg: impl Into<String>) -> Error {
        Error::new(-10, msg)
    }
    pub fn write_packet(msg: impl Into<String>) -> Error {
        Error::new(-11, msg)
    }
    pub fn write_trailer(msg: impl Into<String>) -> Error {
        Error::new(-12, msg)
    }
}

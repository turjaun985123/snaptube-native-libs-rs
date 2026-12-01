//! The minidump container that Crashpad writes for every native crash.
//!
//! Direct evidence from `libcrashlytics-common.so`:
//!
//! * reports are files named `<uuid>.dmp` (strings `".dmp"`,
//!   `"upload_file_minidump"`);
//! * the writer/reader pair lives in Crashpad's `minidump/` sources
//!   (`minidump_file_writer.cc`, `minidump_system_info_writer.cc`,
//!   `minidump_exception_writer.cc`, `minidump_thread_writer.cc`,
//!   `minidump_module_writer.cc`, `minidump_memory_writer.cc`, …);
//! * readers reject bad files with `"minidump signature mismatch"` and
//!   `"minidump version mismatch"` (both strings present);
//! * a dump can also be streamed to the log between the markers
//!   `"-----BEGIN CRASHPAD MINIDUMP-----"` and
//!   `"-----END CRASHPAD MINIDUMP-----"` (`--write-minidump-to-log`).
//!
//! The container layout implemented here is the standard Microsoft
//! minidump layout that Crashpad writes: a 32-byte header
//! (`MINIDUMP_HEADER`), a directory of 12-byte stream entries
//! (`MINIDUMP_DIRECTORY`), then each stream's payload. The header
//! signature constant is the ASCII `"MDMP"`. The header *version*
//! constant (42899) is the standard minidump version — marked
//! **inference**: the binary proves a version check exists
//! (`"minidump version mismatch"`) but its numeric value was not
//! extracted from this build. Stream *payloads* are treated as opaque
//! bytes: their per-stream C-struct layouts (system info, exception,
//! thread/module lists) were not recovered field-by-field from this
//! stripped binary, and this port does not fabricate them.

use std::fmt;

/// `"MDMP"` — the minidump signature, first four bytes of every dump.
pub const SIGNATURE: u32 = 0x504D_444D;

/// Standard minidump version written in the header. **Inference**
/// (standard constant; see module docs).
pub const VERSION: u32 = 42899;

/// Header size in bytes (`MINIDUMP_HEADER`).
pub const HEADER_SIZE: usize = 32;

/// Directory entry size in bytes (`MINIDUMP_DIRECTORY`).
pub const DIRECTORY_ENTRY_SIZE: usize = 12;

/// Well-known stream type numbers (standard minidump numbering, the
/// same numbering Crashpad's writers use — the writer source file
/// names in the binary evidence which of these streams exist).
pub mod stream_type {
    /// `ThreadListStream` — `minidump_thread_writer.cc`.
    pub const THREAD_LIST: u32 = 3;
    /// `ModuleListStream` — `minidump_module_writer.cc`.
    pub const MODULE_LIST: u32 = 4;
    /// `MemoryListStream` — `minidump_memory_writer.cc`.
    pub const MEMORY_LIST: u32 = 5;
    /// `ExceptionStream` — `minidump_exception_writer.cc`.
    pub const EXCEPTION: u32 = 6;
    /// `SystemInfoStream` — `minidump_system_info_writer.cc`.
    pub const SYSTEM_INFO: u32 = 7;
    /// `MiscInfoStream`.
    pub const MISC_INFO: u32 = 15;
}

/// One stream in a minidump: a type number plus its raw payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// Stream type (see [`stream_type`]).
    pub stream_type: u32,
    /// Raw payload bytes, exactly as stored in the file.
    pub data: Vec<u8>,
}

/// A parsed or to-be-written minidump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Minidump {
    /// Seconds since the Unix epoch (`timeDateStamp` header field).
    pub timestamp_unix: u32,
    /// Header flags (`flags` header field).
    pub flags: u64,
    /// The streams, in directory order.
    pub streams: Vec<Stream>,
}

impl Minidump {
    /// An empty dump with the given timestamp.
    pub fn new(timestamp_unix: u32) -> Minidump {
        Minidump {
            timestamp_unix,
            flags: 0,
            streams: Vec::new(),
        }
    }

    /// Appends a stream and returns `&mut self` for chaining.
    pub fn add_stream(&mut self, stream_type: u32, data: Vec<u8>) -> &mut Self {
        self.streams.push(Stream { stream_type, data });
        self
    }

    /// Finds the first stream of the given type, if any.
    pub fn stream(&self, stream_type: u32) -> Option<&Stream> {
        self.streams.iter().find(|s| s.stream_type == stream_type)
    }

    /// Serializes to the on-disk byte form: header, directory, then
    /// payloads laid out back to back. The header checksum field is
    /// written as 0, as Crashpad does not checksum dumps.
    pub fn to_bytes(&self) -> Vec<u8> {
        let dir_rva = HEADER_SIZE as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&SIGNATURE.to_le_bytes());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&(self.streams.len() as u32).to_le_bytes());
        out.extend_from_slice(&dir_rva.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // checkSum
        out.extend_from_slice(&self.timestamp_unix.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        // Directory (payload RVAs computed ahead of writing payloads).
        let mut payload_rva = HEADER_SIZE + DIRECTORY_ENTRY_SIZE * self.streams.len();
        for stream in &self.streams {
            out.extend_from_slice(&stream.stream_type.to_le_bytes());
            out.extend_from_slice(&(stream.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload_rva as u32).to_le_bytes());
            payload_rva += stream.data.len();
        }
        for stream in &self.streams {
            out.extend_from_slice(&stream.data);
        }
        out
    }

    /// Parses the on-disk byte form. The signature and version checks
    /// mirror the native reader's `"minidump signature mismatch"` /
    /// `"minidump version mismatch"` rejections.
    pub fn parse(bytes: &[u8]) -> Result<Minidump, MinidumpError> {
        if bytes.len() < HEADER_SIZE {
            return Err(MinidumpError::TooShort);
        }
        let u32_at = |offset: usize| -> u32 {
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        if u32_at(0) != SIGNATURE {
            return Err(MinidumpError::SignatureMismatch);
        }
        if u32_at(4) != VERSION {
            return Err(MinidumpError::VersionMismatch);
        }
        let stream_count = u32_at(8) as usize;
        let dir_rva = u32_at(12) as usize;
        let timestamp_unix = u32_at(20);
        let flags = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
            bytes[31],
        ]);
        let dir_end = dir_rva
            .checked_add(stream_count * DIRECTORY_ENTRY_SIZE)
            .ok_or(MinidumpError::OutOfBounds)?;
        if dir_end > bytes.len() {
            return Err(MinidumpError::OutOfBounds);
        }
        let mut streams = Vec::with_capacity(stream_count);
        for i in 0..stream_count {
            let entry = dir_rva + i * DIRECTORY_ENTRY_SIZE;
            let stream_type = u32_at(entry);
            let size = u32_at(entry + 4) as usize;
            let rva = u32_at(entry + 8) as usize;
            let end = rva.checked_add(size).ok_or(MinidumpError::OutOfBounds)?;
            if end > bytes.len() {
                return Err(MinidumpError::OutOfBounds);
            }
            streams.push(Stream {
                stream_type,
                data: bytes[rva..end].to_vec(),
            });
        }
        Ok(Minidump {
            timestamp_unix,
            flags,
            streams,
        })
    }
}

/// Why a minidump could not be parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinidumpError {
    /// Fewer than [`HEADER_SIZE`] bytes.
    TooShort,
    /// First four bytes are not `"MDMP"` (native: `"minidump signature mismatch"`).
    SignatureMismatch,
    /// Header version is not [`VERSION`] (native: `"minidump version mismatch"`).
    VersionMismatch,
    /// A directory entry points outside the buffer.
    OutOfBounds,
}

impl fmt::Display for MinidumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            MinidumpError::TooShort => "minidump too short for header",
            MinidumpError::SignatureMismatch => "minidump signature mismatch",
            MinidumpError::VersionMismatch => "minidump version mismatch",
            MinidumpError::OutOfBounds => "minidump stream out of bounds",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for MinidumpError {}

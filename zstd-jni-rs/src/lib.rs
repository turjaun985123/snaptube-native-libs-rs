//! Pure-Rust, zero-dependency clean-room port (**subset** — see the crate
//! README for the exact statement) of `libzstd-jni-1.5.7-11.so`, the
//! Zstandard JNI binding (zstd 1.5.7, zstd-jni build 11, Java package
//! `com.github.luben.zstd`) shipped in the SnapTube APK.
//!
//! The API mirrors the recovered Java surface of `com.github.luben.zstd.Zstd`
//! and the `ZstdCompressCtx` / `ZstdDecompressCtx` classes:
//!
//! * one-shot [`compress`] / [`decompress`] with a level parameter,
//! * [`compress_bound`], [`decompressed_size`] / [`get_frame_content_size`],
//!   [`find_frame_compressed_size`], [`get_dict_id_from_frame`],
//! * version / limit constants ([`version_string`], [`version_number`],
//!   [`magic_number`], [`default_compression_level`], …),
//! * an [`Error`] / [`ErrorCode`] pair mirroring `ZSTD_ErrorCode` and the
//!   Java `ZstdException` (which carries the numeric error code).
//!
//! Codec subset: the encoder emits spec-valid zstd frames made only of
//! **Raw** and **RLE** blocks; the decoder accepts frames made of Raw,
//! RLE and **Compressed** blocks (FSE/Huffman entropy-coded literals
//! and sequences, implemented in the `decode` module) plus skippable
//! frames and optional XXH64 content checksums. Dictionary frames are
//! rejected.

#![forbid(unsafe_code)]

mod decode;
pub mod xxh64;

/// zstd frame magic number (`ZSTD_MAGICNUMBER`), verified in the binary:
/// the JNI `Zstd_magicNumber` export at 0x67160 returns 0xFD2FB528.
pub const MAGIC_NUMBER: u32 = 0xFD2F_B528;
/// First skippable-frame magic (`ZSTD_MAGIC_SKIPPABLE_START`).
pub const MAGIC_SKIPPABLE_START: u32 = 0x184D_2A50;
/// Last skippable-frame magic.
pub const MAGIC_SKIPPABLE_END: u32 = 0x184D_2A5F;
/// Maximum regenerated size of one block (`ZSTD_BLOCKSIZE_MAX`); the JNI
/// `Zstd_blockSizeMax` export at 0x6716c returns 131072.
pub const BLOCK_SIZE_MAX: usize = 131_072;
/// `ZSTD_WINDOWLOG_MIN` (JNI export at 0x6712c returns 10).
pub const WINDOW_LOG_MIN: u32 = 10;
/// `ZSTD_WINDOWLOG_MAX` (JNI export at 0x67134 returns 31 on this platform).
pub const WINDOW_LOG_MAX: u32 = 31;
/// `ZSTD_CLEVEL_DEFAULT` (JNI export at 0x67174 returns 3).
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;
/// `ZSTD_maxCLevel()`.
pub const MAX_COMPRESSION_LEVEL: i32 = 22;
/// `ZSTD_minCLevel()`.
pub const MIN_COMPRESSION_LEVEL: i32 = -131_072;

/// Error codes mirroring `ZSTD_ErrorCode` from zstd 1.5.7.
///
/// Every numeric value below was recovered from the binary itself: the
/// JNI constant accessors `Java_com_github_luben_zstd_Zstd_err*` at
/// 0x67184..0x6723c are two-instruction functions returning exactly these
/// values (e.g. `errPrefixUnknown` @ 0x67194 returns 10,
/// `errCorruptionDetected` @ 0x671b4 returns 20,
/// `errDstSizeTooSmall` @ 0x67224 returns 70).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum ErrorCode {
    NoError = 0,
    Generic = 1,
    PrefixUnknown = 10,
    VersionUnsupported = 12,
    FrameParameterUnsupported = 14,
    FrameParameterWindowTooLarge = 16,
    CorruptionDetected = 20,
    ChecksumWrong = 22,
    DictionaryCorrupted = 30,
    DictionaryWrong = 32,
    DictionaryCreationFailed = 34,
    ParameterUnsupported = 40,
    ParameterOutOfBound = 42,
    TableLogTooLarge = 44,
    MaxSymbolValueTooLarge = 46,
    MaxSymbolValueTooSmall = 48,
    StageWrong = 60,
    InitMissing = 62,
    MemoryAllocation = 64,
    WorkSpaceTooSmall = 66,
    DstSizeTooSmall = 70,
    SrcSizeWrong = 72,
    DstBufferNull = 74,
}

impl ErrorCode {
    /// The numeric code, as returned by `ZSTD_getErrorCode` and carried by
    /// the Java `ZstdException.getErrorCode()`.
    pub fn code(self) -> u64 {
        self as u64
    }

    /// Recover an [`ErrorCode`] from its numeric value, if known.
    pub fn from_code(value: u64) -> Option<ErrorCode> {
        Some(match value {
            0 => ErrorCode::NoError,
            1 => ErrorCode::Generic,
            10 => ErrorCode::PrefixUnknown,
            12 => ErrorCode::VersionUnsupported,
            14 => ErrorCode::FrameParameterUnsupported,
            16 => ErrorCode::FrameParameterWindowTooLarge,
            20 => ErrorCode::CorruptionDetected,
            22 => ErrorCode::ChecksumWrong,
            30 => ErrorCode::DictionaryCorrupted,
            32 => ErrorCode::DictionaryWrong,
            34 => ErrorCode::DictionaryCreationFailed,
            40 => ErrorCode::ParameterUnsupported,
            42 => ErrorCode::ParameterOutOfBound,
            44 => ErrorCode::TableLogTooLarge,
            46 => ErrorCode::MaxSymbolValueTooLarge,
            48 => ErrorCode::MaxSymbolValueTooSmall,
            60 => ErrorCode::StageWrong,
            62 => ErrorCode::InitMissing,
            64 => ErrorCode::MemoryAllocation,
            66 => ErrorCode::WorkSpaceTooSmall,
            70 => ErrorCode::DstSizeTooSmall,
            72 => ErrorCode::SrcSizeWrong,
            74 => ErrorCode::DstBufferNull,
            _ => return None,
        })
    }

    /// Short descriptive name (this port's own wording, keyed by code).
    pub fn description(self) -> &'static str {
        match self {
            ErrorCode::NoError => "no error",
            ErrorCode::Generic => "generic error",
            ErrorCode::PrefixUnknown => "unknown magic number / frame prefix",
            ErrorCode::VersionUnsupported => "version unsupported",
            ErrorCode::FrameParameterUnsupported => "frame parameter unsupported",
            ErrorCode::FrameParameterWindowTooLarge => "frame parameter window too large",
            ErrorCode::CorruptionDetected => "corruption detected",
            ErrorCode::ChecksumWrong => "checksum wrong",
            ErrorCode::DictionaryCorrupted => "dictionary corrupted",
            ErrorCode::DictionaryWrong => "dictionary wrong",
            ErrorCode::DictionaryCreationFailed => "dictionary creation failed",
            ErrorCode::ParameterUnsupported => "parameter unsupported",
            ErrorCode::ParameterOutOfBound => "parameter out of bound",
            ErrorCode::TableLogTooLarge => "table log too large",
            ErrorCode::MaxSymbolValueTooLarge => "max symbol value too large",
            ErrorCode::MaxSymbolValueTooSmall => "max symbol value too small",
            ErrorCode::StageWrong => "wrong stage",
            ErrorCode::InitMissing => "init missing",
            ErrorCode::MemoryAllocation => "memory allocation error",
            ErrorCode::WorkSpaceTooSmall => "workspace too small",
            ErrorCode::DstSizeTooSmall => "destination size too small",
            ErrorCode::SrcSizeWrong => "source size wrong",
            ErrorCode::DstBufferNull => "destination buffer null",
        }
    }
}

/// Error type mirroring the Java `ZstdException`: zstd failures carry a
/// [`ErrorCode`]; constructs this subset port deliberately does not
/// implement are reported separately as [`Error::Unsupported`] so callers
/// can tell "invalid input" apart from "valid input beyond the subset".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A zstd error, mirroring `ZSTD_ErrorCode` / `ZstdException`.
    Zstd(ErrorCode),
    /// Valid zstd input (or requested operation) outside this port's
    /// documented subset.
    Unsupported(&'static str),
}

impl Error {
    /// The numeric zstd error code, when this is a zstd error.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Error::Zstd(code) => Some(*code),
            Error::Unsupported(_) => None,
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Zstd(code) => {
                write!(f, "zstd error {}: {}", code.code(), code.description())
            }
            Error::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

fn err(code: ErrorCode) -> Error {
    Error::Zstd(code)
}

/// `ZSTD_versionString()` — the string `1.5.7` is embedded in the binary
/// and in the library file name.
pub fn version_string() -> &'static str {
    "1.5.7"
}

/// `ZSTD_versionNumber()` — zstd's `ZSTD_VERSION_NUMBER` packing:
/// major*100*100 + minor*100 + release = 1*10000 + 5*100 + 7.
pub fn version_number() -> u32 {
    10_507
}

/// JNI `Zstd.magicNumber()`.
pub fn magic_number() -> u32 {
    MAGIC_NUMBER
}

/// JNI `Zstd.defaultCompressionLevel()`.
pub fn default_compression_level() -> i32 {
    DEFAULT_COMPRESSION_LEVEL
}

/// JNI `Zstd.minCompressionLevel()`.
pub fn min_compression_level() -> i32 {
    MIN_COMPRESSION_LEVEL
}

/// JNI `Zstd.maxCompressionLevel()`.
pub fn max_compression_level() -> i32 {
    MAX_COMPRESSION_LEVEL
}

/// JNI `Zstd.blockSizeMax()`.
pub fn block_size_max() -> usize {
    BLOCK_SIZE_MAX
}

/// JNI `Zstd.windowLogMin()`.
pub fn window_log_min() -> u32 {
    WINDOW_LOG_MIN
}

/// JNI `Zstd.windowLogMax()`.
pub fn window_log_max() -> u32 {
    WINDOW_LOG_MAX
}

/// `ZSTD_compressBound(srcSize)`: the worst-case compressed size bound,
/// using the same formula as the zstd header macro.
pub fn compress_bound(src_size: usize) -> usize {
    let margin: usize = if src_size < 128 * 1024 {
        (128 * 1024 - src_size) >> 11
    } else {
        0
    };
    src_size + (src_size >> 8) + margin
}

fn check_level(level: i32) -> Result<()> {
    if !(MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL).contains(&level) {
        return Err(err(ErrorCode::ParameterOutOfBound));
    }
    Ok(())
}

/// Encode a window descriptor byte for the smallest spec window that is
/// at least `wanted` bytes (and at least the 1 KiB minimum).
fn window_descriptor(wanted: u64) -> u8 {
    let wanted = wanted.max(1 << WINDOW_LOG_MIN);
    let mut exponent: u32 = 0;
    loop {
        let window_log = WINDOW_LOG_MIN + exponent;
        let base: u64 = 1u64 << window_log;
        if base >= wanted {
            return (exponent as u8) << 3;
        }
        let add_step: u64 = base >> 3;
        let extra: u64 = wanted - base;
        let mantissa: u64 = extra.div_ceil(add_step);
        if mantissa <= 7 {
            return ((exponent as u8) << 3) | (mantissa as u8);
        }
        exponent += 1;
    }
}

fn all_same_byte(chunk: &[u8]) -> bool {
    match chunk.first() {
        None => false,
        Some(first) => chunk.iter().all(|b| b == first),
    }
}

/// Options accepted by [`compress_with_options`] / [`CompressCtx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressOptions {
    /// Compression level. Accepted and range-checked like the original
    /// (`-131072..=22`); in this subset it does not change the output,
    /// because only Raw/RLE blocks are emitted.
    pub level: i32,
    /// Write the 4-byte XXH64 content checksum at the end of the frame.
    pub checksum: bool,
    /// Write the frame content size into the header. When false, a
    /// window descriptor is written instead of the single-segment form.
    pub content_size: bool,
    /// Write a (zero) dictionary-id field into the header.
    pub dict_id: bool,
}

impl Default for CompressOptions {
    fn default() -> Self {
        CompressOptions {
            level: DEFAULT_COMPRESSION_LEVEL,
            checksum: false,
            content_size: true,
            dict_id: false,
        }
    }
}

/// One-shot compression, mirroring Java `Zstd.compress(byte[], int level)`
/// (which returns the compressed bytes). The `level` is validated but
/// does not affect the output of this subset encoder.
pub fn compress(data: &[u8], level: i32) -> Result<Vec<u8>> {
    let options = CompressOptions {
        level,
        ..CompressOptions::default()
    };
    compress_with_options(data, options)
}

/// One-shot compression with explicit frame options.
pub fn compress_with_options(data: &[u8], options: CompressOptions) -> Result<Vec<u8>> {
    check_level(options.level)?;
    let content_len = data.len() as u64;
    let mut out: Vec<u8> = Vec::with_capacity(compress_bound(data.len()));
    out.extend_from_slice(&MAGIC_NUMBER.to_le_bytes());

    // Frame header descriptor.
    let single_segment = options.content_size;
    let (fcs_flag, fcs_bytes): (u8, usize) = if !options.content_size {
        (0, 0)
    } else if content_len < 256 {
        (0, 1) // single-segment with 1-byte FCS
    } else if content_len <= 65_791 {
        (1, 2)
    } else if content_len <= 0xFFFF_FFFF {
        (2, 4)
    } else {
        (3, 8)
    };
    let mut descriptor: u8 = fcs_flag << 6;
    if single_segment {
        descriptor |= 1 << 5;
    }
    if options.checksum {
        descriptor |= 1 << 2;
    }
    if options.dict_id {
        descriptor |= 1; // dictID flag = 1 -> one dictID byte follows
    }
    out.push(descriptor);
    if !single_segment {
        out.push(window_descriptor(content_len.max(1)));
    }
    if options.dict_id {
        out.push(0); // dictionary id 0 = no dictionary
    }
    match fcs_bytes {
        0 => {}
        1 => out.push(content_len as u8),
        2 => out.extend_from_slice(&((content_len - 256) as u16).to_le_bytes()),
        4 => out.extend_from_slice(&(content_len as u32).to_le_bytes()),
        _ => out.extend_from_slice(&content_len.to_le_bytes()),
    }

    // Blocks of at most BLOCK_SIZE_MAX regenerated bytes.
    if data.is_empty() {
        // One last, empty, Raw block.
        push_block_header(&mut out, true, 0, 0);
    } else {
        let mut chunks = data.chunks(BLOCK_SIZE_MAX).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            if all_same_byte(chunk) {
                push_block_header(&mut out, last, 1, chunk.len() as u32);
                out.push(chunk[0]);
            } else {
                push_block_header(&mut out, last, 0, chunk.len() as u32);
                out.extend_from_slice(chunk);
            }
        }
    }

    if options.checksum {
        let hash = xxh64::xxh64(data, 0) as u32;
        out.extend_from_slice(&hash.to_le_bytes());
    }
    Ok(out)
}

fn push_block_header(out: &mut Vec<u8>, last: bool, block_type: u32, block_size: u32) {
    let value: u32 = (last as u32) | (block_type << 1) | (block_size << 3);
    out.push((value & 0xFF) as u8);
    out.push(((value >> 8) & 0xFF) as u8);
    out.push(((value >> 16) & 0xFF) as u8);
}

/// Parsed zstd frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Frame content size, when the header carries one.
    pub content_size: Option<u64>,
    /// Window size in bytes (for a single-segment frame, the content size).
    pub window_size: u64,
    /// Dictionary id (0 = no dictionary).
    pub dict_id: u32,
    /// Whether a 4-byte content checksum follows the last block.
    pub has_checksum: bool,
    /// Total header size in bytes, including the 4-byte magic number.
    pub header_size: usize,
    /// Whether the single-segment flag was set.
    pub single_segment: bool,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(err(ErrorCode::SrcSizeWrong));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return Err(err(ErrorCode::SrcSizeWrong));
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u32_le(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
}

fn is_skippable(magic: u32) -> bool {
    (MAGIC_SKIPPABLE_START..=MAGIC_SKIPPABLE_END).contains(&magic)
}

/// Parse the header of a zstd frame starting at the beginning of `src`.
/// `src` must start with the frame's magic number.
pub fn parse_frame_header(src: &[u8]) -> Result<FrameHeader> {
    let mut r = Reader { data: src, pos: 0 };
    let magic = r.u32_le()?;
    if magic != MAGIC_NUMBER {
        return Err(err(ErrorCode::PrefixUnknown));
    }
    let descriptor = r.byte()?;
    let fcs_flag = descriptor >> 6;
    let single_segment = descriptor & (1 << 5) != 0;
    let has_checksum = descriptor & (1 << 2) != 0;
    let dict_flag = descriptor & 0x03;

    let mut window_size: u64 = 0;
    if !single_segment {
        let wd = r.byte()?;
        let exponent = (wd >> 3) as u32;
        let mantissa = (wd & 0x07) as u64;
        let window_log = WINDOW_LOG_MIN + exponent;
        let base: u64 = 1u64 << window_log;
        window_size = base + (base >> 3) * mantissa;
    }

    let dict_id: u32 = match dict_flag {
        0 => 0,
        1 => r.byte()? as u32,
        2 => {
            let s = r.take(2)?;
            u16::from_le_bytes([s[0], s[1]]) as u32
        }
        _ => r.u32_le()?,
    };

    let fcs_len: usize = match (fcs_flag, single_segment) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        _ => 8,
    };
    let content_size: Option<u64> = if fcs_len == 0 {
        None
    } else {
        let s = r.take(fcs_len)?;
        let mut value: u64 = 0;
        for (i, b) in s.iter().enumerate() {
            value |= (*b as u64) << (8 * i);
        }
        if fcs_len == 2 {
            value += 256;
        }
        Some(value)
    };
    if single_segment {
        window_size = content_size.unwrap_or(0);
    }

    Ok(FrameHeader {
        content_size,
        window_size,
        dict_id,
        has_checksum,
        header_size: r.pos,
        single_segment,
    })
}

/// Scan one frame starting at `pos` (which must point at a zstd or
/// skippable frame) and return the offset just past its end.
fn scan_frame(src: &[u8], start: usize) -> Result<usize> {
    let mut r = Reader {
        data: src,
        pos: start,
    };
    let magic = r.u32_le()?;
    if is_skippable(magic) {
        let size = r.u32_le()? as usize;
        r.take(size)?;
        return Ok(r.pos);
    }
    if magic != MAGIC_NUMBER {
        return Err(err(ErrorCode::PrefixUnknown));
    }
    // Re-parse the header from the frame start to learn its size.
    let header = parse_frame_header(&src[start..])?;
    r.pos = start + header.header_size;
    loop {
        let s = r.take(3)?;
        let block_header = (s[0] as u32) | ((s[1] as u32) << 8) | ((s[2] as u32) << 16);
        let last = block_header & 1 != 0;
        let block_type = (block_header >> 1) & 0x03;
        let block_size = (block_header >> 3) as usize;
        match block_type {
            0 => {
                r.take(block_size)?;
            }
            1 => {
                r.take(1)?;
            }
            2 => {
                r.take(block_size)?;
            }
            _ => return Err(err(ErrorCode::CorruptionDetected)),
        }
        if last {
            break;
        }
    }
    if header.has_checksum {
        r.take(4)?;
    }
    Ok(r.pos)
}

/// `ZSTD_findFrameCompressedSize`: the compressed size of the first
/// frame in `src`.
pub fn find_frame_compressed_size(src: &[u8]) -> Result<usize> {
    scan_frame(src, 0)
}

/// `ZSTD_getDecompressedSize` / Java `Zstd.decompressedSize(byte[])`:
/// the content size stored in the first zstd frame's header, or `None`
/// when the frame does not carry one. Skippable frames are skipped.
pub fn decompressed_size(src: &[u8]) -> Result<Option<u64>> {
    let mut pos = 0usize;
    loop {
        let mut r = Reader { data: src, pos };
        let magic = r.u32_le()?;
        if is_skippable(magic) {
            let size = r.u32_le()? as usize;
            r.take(size)?;
            pos = r.pos;
            continue;
        }
        if magic != MAGIC_NUMBER {
            return Err(err(ErrorCode::PrefixUnknown));
        }
        let header = parse_frame_header(&src[pos..])?;
        return Ok(header.content_size);
    }
}

/// Java `Zstd.getFrameContentSize` — same value as [`decompressed_size`].
pub fn get_frame_content_size(src: &[u8]) -> Result<Option<u64>> {
    decompressed_size(src)
}

/// Java `Zstd.getDictIdFromFrame`: the dictionary id in the first zstd
/// frame's header (0 when the frame uses no dictionary).
pub fn get_dict_id_from_frame(src: &[u8]) -> Result<u32> {
    let mut pos = 0usize;
    loop {
        let mut r = Reader { data: src, pos };
        let magic = r.u32_le()?;
        if is_skippable(magic) {
            let size = r.u32_le()? as usize;
            r.take(size)?;
            pos = r.pos;
            continue;
        }
        if magic != MAGIC_NUMBER {
            return Err(err(ErrorCode::PrefixUnknown));
        }
        let header = parse_frame_header(&src[pos..])?;
        return Ok(header.dict_id);
    }
}

/// One-shot decompression, mirroring Java `Zstd.decompress(byte[], int)`
/// and `Zstd.decompressFrame(byte[])`: decodes every concatenated frame
/// in `src` (skippable frames are ignored).
///
/// Frames must use no dictionary. Raw, RLE and Compressed
/// (FSE/Huffman entropy-coded) blocks are all decoded.
pub fn decompress(src: &[u8]) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < src.len() {
        let frame_end = decompress_one_frame(src, pos, &mut out)?;
        pos = frame_end;
    }
    Ok(out)
}

fn decompress_one_frame(src: &[u8], start: usize, out: &mut Vec<u8>) -> Result<usize> {
    let mut r = Reader {
        data: src,
        pos: start,
    };
    let magic = r.u32_le()?;
    if is_skippable(magic) {
        let size = r.u32_le()? as usize;
        r.take(size)?;
        return Ok(r.pos);
    }
    if magic != MAGIC_NUMBER {
        return Err(err(ErrorCode::PrefixUnknown));
    }
    let header = parse_frame_header(&src[start..])?;
    if header.dict_id != 0 {
        return Err(err(ErrorCode::DictionaryWrong));
    }
    r.pos = start + header.header_size;
    let block_limit: usize = if header.window_size == 0 {
        BLOCK_SIZE_MAX
    } else if header.window_size > BLOCK_SIZE_MAX as u64 {
        BLOCK_SIZE_MAX
    } else {
        header.window_size as usize
    };
    let frame_content_start = out.len();
    if let Some(size) = header.content_size {
        out.try_reserve(size as usize)
            .map_err(|_| err(ErrorCode::MemoryAllocation))?;
    }
    let mut frame_state = decode::FrameState::new();
    loop {
        let s = r.take(3)?;
        let block_header = (s[0] as u32) | ((s[1] as u32) << 8) | ((s[2] as u32) << 16);
        let last = block_header & 1 != 0;
        let block_type = (block_header >> 1) & 0x03;
        let block_size = (block_header >> 3) as usize;
        match block_type {
            0 => {
                // Raw block: block_size is both compressed and regenerated size.
                if block_size > block_limit {
                    return Err(err(ErrorCode::CorruptionDetected));
                }
                let bytes = r.take(block_size)?;
                out.extend_from_slice(bytes);
            }
            1 => {
                // RLE block: one byte repeated block_size times.
                if block_size > block_limit {
                    return Err(err(ErrorCode::CorruptionDetected));
                }
                let byte = r.byte()?;
                out.resize(out.len() + block_size, byte);
            }
            2 => {
                // Compressed block: FSE/Huffman literals + sequences.
                if block_size > block_limit {
                    return Err(err(ErrorCode::CorruptionDetected));
                }
                let content = r.take(block_size)?;
                decode::decode_compressed_block(
                    content,
                    &mut frame_state,
                    out,
                    frame_content_start,
                    header.window_size,
                    block_limit,
                )?;
            }
            _ => return Err(err(ErrorCode::CorruptionDetected)),
        }
        if last {
            break;
        }
    }
    if header.has_checksum {
        let s = r.take(4)?;
        let expected = u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
        let actual = xxh64::xxh64(&out[frame_content_start..], 0) as u32;
        if actual != expected {
            return Err(err(ErrorCode::ChecksumWrong));
        }
    }
    if let Some(size) = header.content_size {
        if (out.len() - frame_content_start) as u64 != size {
            return Err(err(ErrorCode::CorruptionDetected));
        }
    }
    Ok(r.pos)
}

/// Mirror of the Java `ZstdCompressCtx` class: a reusable compression
/// context carrying level / checksum / content-size / dict-id settings.
///
/// Only the settings meaningful to this subset are honoured; see the
/// crate README for the subset statement.
#[derive(Debug, Clone)]
pub struct CompressCtx {
    options: CompressOptions,
}

impl Default for CompressCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl CompressCtx {
    /// Java `ZstdCompressCtx()` constructor.
    pub fn new() -> Self {
        CompressCtx {
            options: CompressOptions::default(),
        }
    }

    /// Java `setLevel(int)`.
    pub fn set_level(&mut self, level: i32) -> Result<()> {
        check_level(level)?;
        self.options.level = level;
        Ok(())
    }

    /// Java `setChecksum(boolean)`.
    pub fn set_checksum(&mut self, checksum: bool) {
        self.options.checksum = checksum;
    }

    /// Java `setContentSize(boolean)`.
    pub fn set_content_size(&mut self, content_size: bool) {
        self.options.content_size = content_size;
    }

    /// Java `setDictID(boolean)`.
    pub fn set_dict_id(&mut self, dict_id: bool) {
        self.options.dict_id = dict_id;
    }

    /// Java `compress(byte[])`: one-shot compression with this context.
    pub fn compress(&self, data: &[u8]) -> Result<Vec<u8>> {
        compress_with_options(data, self.options)
    }
}

/// Mirror of the Java `ZstdDecompressCtx` class: a reusable
/// decompression context. This subset keeps no per-context state.
#[derive(Debug, Clone, Default)]
pub struct DecompressCtx {
    _private: (),
}

impl DecompressCtx {
    /// Java `ZstdDecompressCtx()` constructor.
    pub fn new() -> Self {
        DecompressCtx { _private: () }
    }

    /// Java `reset()`: no state to reset in this subset.
    pub fn reset(&mut self) {}

    /// Java `decompress(byte[], int)`: one-shot decompression.
    pub fn decompress(&self, data: &[u8]) -> Result<Vec<u8>> {
        decompress(data)
    }
}

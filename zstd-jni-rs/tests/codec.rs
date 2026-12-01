//! Tests for the zstd-jni-rs subset codec.
//!
//! NOTE (write-only mode): these tests were written but NOT run locally;
//! they are executed by GitHub Actions CI. Status: UNVERIFIED — awaiting CI.
//!
//! No reference `zstd` binary or Python `zstandard` module was available
//! on the analysis host, so cross-checks against a reference decoder are
//! expressed as hand-constructed spec frames (built byte-by-byte from
//! RFC 8878) decoded by this crate, plus byte-exact expectations for
//! this crate's own encoder output.

use zstd_jni::{compress, decompress, Error, ErrorCode};

fn round_trip(data: &[u8]) {
    let frame = compress(data, 3).expect("compress");
    assert!(frame.len() <= zstd_jni::compress_bound(data.len()) + 64);
    let back = decompress(&frame).expect("decompress");
    assert_eq!(back, data);
}

#[test]
fn round_trip_empty() {
    round_trip(b"");
}

#[test]
fn round_trip_one_byte() {
    round_trip(b"x");
}

#[test]
fn round_trip_text() {
    round_trip(b"The quick brown fox jumps over the lazy dog. 1234567890");
}

#[test]
fn round_trip_all_same_byte_uses_rle() {
    let data = vec![0xABu8; 100_000];
    let frame = compress(&data, 3).expect("compress");
    // An RLE-only frame for 100_000 identical bytes is tiny:
    // magic(4) + descriptor(1) + FCS(4) + block header(3) + 1 byte.
    assert_eq!(frame.len(), 13);
    assert_eq!(decompress(&frame).expect("decompress"), data);
}

#[test]
fn round_trip_across_block_boundary() {
    // Deterministic pseudo-random data larger than the 128 KiB block max.
    let mut data = Vec::with_capacity(300_000);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..300_000 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
    }
    round_trip(&data);
}

#[test]
fn round_trip_mixed_runs() {
    let mut data = Vec::new();
    data.extend_from_slice(&[7u8; 50_000]);
    data.extend_from_slice(b"a short literal run in the middle");
    data.extend_from_slice(&[9u8; 200_000]);
    round_trip(&data);
}

#[test]
fn empty_frame_exact_bytes() {
    // magic + descriptor 0x20 (single-segment, FCS flag 0)
    // + 1-byte FCS (0) + last/empty/Raw block header (0x000001).
    let frame = compress(b"", 3).expect("compress");
    assert_eq!(
        frame,
        vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00]
    );
}

#[test]
fn rle_frame_exact_bytes() {
    // "aaaa": descriptor 0x20, FCS = 4, block header value
    // last(1) | RLE(1)<<1 | 4<<3 = 0x23, then the single byte 'a'.
    let frame = compress(b"aaaa", 3).expect("compress");
    assert_eq!(
        frame,
        vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x04, 0x23, 0x00, 0x00, 0x61]
    );
}

#[test]
fn raw_frame_exact_bytes() {
    // "abc": descriptor 0x20, FCS = 3, block header value
    // last(1) | Raw(0)<<1 | 3<<3 = 0x19, then the literal bytes.
    let frame = compress(b"abc", 3).expect("compress");
    assert_eq!(
        frame,
        vec![
            0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x03, 0x19, 0x00, 0x00, b'a', b'b', b'c'
        ]
    );
}

#[test]
fn hand_built_window_descriptor_frame_decodes() {
    // Hand-built per RFC 8878: no FCS, no checksum, not single-segment,
    // window descriptor 0x00 (window = 1 KiB), one last Raw block "hi".
    let frame: &[u8] = &[
        0x28, 0xB5, 0x2F, 0xFD, // magic
        0x00, // descriptor: FCS flag 0, no single-segment, no checksum, no dict
        0x00, // window descriptor: exponent 0, mantissa 0 -> 1 KiB
        0x11, 0x00, 0x00, // block header: last | Raw | size 2 -> 1 + (2<<3) = 0x11
        b'h', b'i',
    ];
    assert_eq!(decompress(frame).expect("decompress"), b"hi");
    assert_eq!(zstd_jni::decompressed_size(frame).expect("size"), None);
}

#[test]
fn hand_built_rle_frame_decodes() {
    // Single-segment, FCS = 5, one last RLE block of size 5, byte 'z'.
    let frame: &[u8] = &[
        0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x05, 0x2B, 0x00, 0x00, b'z',
    ];
    assert_eq!(decompress(frame).expect("decompress"), b"zzzzz");
}

#[test]
fn skippable_frame_is_ignored() {
    let mut stream: Vec<u8> = Vec::new();
    // Skippable frame: magic 0x184D2A50, size 3, payload "xyz".
    stream.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 0x03, 0x00, 0x00, 0x00]);
    stream.extend_from_slice(b"xyz");
    stream.extend_from_slice(&compress(b"data", 3).expect("compress"));
    assert_eq!(decompress(&stream).expect("decompress"), b"data");
    assert_eq!(
        zstd_jni::decompressed_size(&stream).expect("size"),
        Some(4)
    );
}

#[test]
fn concatenated_frames_decode() {
    let mut stream = compress(b"one ", 3).expect("compress");
    stream.extend_from_slice(&compress(b"two", 3).expect("compress"));
    assert_eq!(decompress(&stream).expect("decompress"), b"one two");
}

#[test]
fn compressed_block_reports_unsupported() {
    // Single-segment, FCS = 5, one last Compressed block of size 1.
    // Block header value: last(1) | Compressed(2)<<1 | 1<<3 = 0x0D.
    let frame: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x05, 0x0D, 0x00, 0x00, 0x00];
    match decompress(frame) {
        Err(Error::Unsupported(what)) => {
            assert!(what.contains("Compressed block"), "got: {what}");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn bad_magic_reports_prefix_unknown() {
    match decompress(&[0x00, 0x01, 0x02, 0x03, 0x04]) {
        Err(Error::Zstd(ErrorCode::PrefixUnknown)) => {}
        other => panic!("expected PrefixUnknown, got {other:?}"),
    }
}

#[test]
fn truncated_frame_reports_src_size_wrong() {
    let frame = compress(b"hello world", 3).expect("compress");
    let truncated = &frame[..frame.len() - 2];
    match decompress(truncated) {
        Err(Error::Zstd(ErrorCode::SrcSizeWrong)) => {}
        other => panic!("expected SrcSizeWrong, got {other:?}"),
    }
}

#[test]
fn checksum_round_trip_and_corruption() {
    let mut ctx = zstd_jni::CompressCtx::new();
    ctx.set_checksum(true);
    let frame = ctx.compress(b"checksum me").expect("compress");
    assert_eq!(decompress(&frame).expect("decompress"), b"checksum me");
    // Flip the last checksum byte.
    let mut bad = frame.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    match decompress(&bad) {
        Err(Error::Zstd(ErrorCode::ChecksumWrong)) => {}
        other => panic!("expected ChecksumWrong, got {other:?}"),
    }
}

#[test]
fn no_content_size_round_trip() {
    let mut ctx = zstd_jni::CompressCtx::new();
    ctx.set_content_size(false);
    let frame = ctx.compress(b"no size in header").expect("compress");
    assert_eq!(
        zstd_jni::decompressed_size(&frame).expect("size"),
        None
    );
    assert_eq!(decompress(&frame).expect("decompress"), b"no size in header");
}

#[test]
fn sizes_and_ids() {
    let frame = compress(b"1234567890", 19).expect("compress");
    assert_eq!(
        zstd_jni::decompressed_size(&frame).expect("size"),
        Some(10)
    );
    assert_eq!(
        zstd_jni::get_frame_content_size(&frame).expect("size"),
        Some(10)
    );
    assert_eq!(
        zstd_jni::find_frame_compressed_size(&frame).expect("find"),
        frame.len()
    );
    assert_eq!(zstd_jni::get_dict_id_from_frame(&frame).expect("dict"), 0);
    let header = zstd_jni::parse_frame_header(&frame).expect("header");
    assert_eq!(header.content_size, Some(10));
    assert!(header.single_segment);
}

#[test]
fn level_validation() {
    assert!(compress(b"x", 22).is_ok());
    assert!(compress(b"x", -131_072).is_ok());
    match compress(b"x", 23) {
        Err(Error::Zstd(ErrorCode::ParameterOutOfBound)) => {}
        other => panic!("expected ParameterOutOfBound, got {other:?}"),
    }
}

#[test]
fn constants_match_binary() {
    assert_eq!(zstd_jni::version_string(), "1.5.7");
    assert_eq!(zstd_jni::version_number(), 10_507);
    assert_eq!(zstd_jni::magic_number(), 0xFD2F_B528);
    assert_eq!(zstd_jni::default_compression_level(), 3);
    assert_eq!(zstd_jni::max_compression_level(), 22);
    assert_eq!(zstd_jni::min_compression_level(), -131_072);
    assert_eq!(zstd_jni::block_size_max(), 131_072);
    assert_eq!(zstd_jni::window_log_min(), 10);
    assert_eq!(zstd_jni::window_log_max(), 31);
}

#[test]
fn error_code_values_match_binary() {
    // Values read from the JNI err* constant accessors in the .so.
    assert_eq!(ErrorCode::NoError.code(), 0);
    assert_eq!(ErrorCode::Generic.code(), 1);
    assert_eq!(ErrorCode::PrefixUnknown.code(), 10);
    assert_eq!(ErrorCode::VersionUnsupported.code(), 12);
    assert_eq!(ErrorCode::FrameParameterUnsupported.code(), 14);
    assert_eq!(ErrorCode::FrameParameterWindowTooLarge.code(), 16);
    assert_eq!(ErrorCode::CorruptionDetected.code(), 20);
    assert_eq!(ErrorCode::ChecksumWrong.code(), 22);
    assert_eq!(ErrorCode::DictionaryCorrupted.code(), 30);
    assert_eq!(ErrorCode::DictionaryWrong.code(), 32);
    assert_eq!(ErrorCode::DictionaryCreationFailed.code(), 34);
    assert_eq!(ErrorCode::ParameterUnsupported.code(), 40);
    assert_eq!(ErrorCode::ParameterOutOfBound.code(), 42);
    assert_eq!(ErrorCode::TableLogTooLarge.code(), 44);
    assert_eq!(ErrorCode::MaxSymbolValueTooLarge.code(), 46);
    assert_eq!(ErrorCode::MaxSymbolValueTooSmall.code(), 48);
    assert_eq!(ErrorCode::StageWrong.code(), 60);
    assert_eq!(ErrorCode::InitMissing.code(), 62);
    assert_eq!(ErrorCode::MemoryAllocation.code(), 64);
    assert_eq!(ErrorCode::WorkSpaceTooSmall.code(), 66);
    assert_eq!(ErrorCode::DstSizeTooSmall.code(), 70);
    assert_eq!(ErrorCode::SrcSizeWrong.code(), 72);
    assert_eq!(ErrorCode::DstBufferNull.code(), 74);
    assert_eq!(ErrorCode::from_code(20), Some(ErrorCode::CorruptionDetected));
    assert_eq!(ErrorCode::from_code(999), None);
}

#[test]
fn xxh64_known_vectors() {
    // Published XXH64 (seed 0) test vectors.
    assert_eq!(zstd_jni::xxh64::xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
    assert_eq!(zstd_jni::xxh64::xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
    assert_eq!(zstd_jni::xxh64::xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
}

#[test]
fn decompress_ctx_wrapper() {
    let mut ctx = zstd_jni::DecompressCtx::new();
    ctx.reset();
    let frame = compress(b"via ctx", 3).expect("compress");
    assert_eq!(ctx.decompress(&frame).expect("decompress"), b"via ctx");
}

//! RFC 1321 test suite plus boundary/streaming tests for the
//! `libfastmd5_v1.so` port.
//!
//! NOTE (write-only wave): these tests were written alongside the crate
//! but, per the project's CI-only rule, are executed by GitHub Actions,
//! not by the author locally. Verification status: UNVERIFIED —
//! awaiting CI.

use fastmd5::{as_hex, md5, md5_hex, transform_native, Md5, INITIAL_STATE};

/// The seven official RFC 1321 §A.5 test cases. The 56-byte case
/// ("abcdbcde...nopq") is itself a padding-boundary case: 56 bytes is
/// exactly where the length field stops fitting in the same block.
#[test]
fn rfc1321_test_suite() {
    let cases: [(&[u8], &str); 7] = [
        (b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "8215ef0796a20bcaaae116d3876c664a",
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(md5_hex(input), expected, "input: {:?}", String::from_utf8_lossy(input));
        assert_eq!(as_hex(&md5(input)), expected);
    }
    // Sanity: the 56-byte RFC case really is 56 bytes long.
    assert_eq!(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".len(), 56);
}

#[test]
fn well_known_vectors() {
    assert_eq!(
        md5_hex(b"The quick brown fox jumps over the lazy dog"),
        "9e107d9d372bb6826bd81d3542a419d6"
    );
    assert_eq!(
        md5_hex(b"The quick brown fox jumps over the lazy dog."),
        "e4d909c290d0fb1ca068ffaddf22cbd0"
    );
}

/// Deterministic pseudo-random bytes (xorshift32) so the streaming
/// tests need no external fixtures.
fn sample_bytes(n: usize) -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

/// For every length around the padding boundaries (55/56/57, 63/64/65,
/// 119/120, 127/128), feeding the same bytes in any chunking must give
/// the one-shot digest. The one-shot path itself is anchored to the
/// published vectors by the tests above (including the 56-byte RFC
/// case), so agreement here validates the boundary handling.
#[test]
fn padding_boundaries_streaming_agrees_with_oneshot() {
    for len in [
        0usize, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129, 1000,
    ] {
        let data = sample_bytes(len);
        let expected = md5(&data);

        // Byte at a time.
        let mut h = Md5::new();
        for &b in &data {
            h.update_byte(b);
        }
        assert_eq!(h.finalize(), expected, "byte-at-a-time, len {len}");

        // Odd-sized chunks straddling block edges.
        let mut h = Md5::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), expected, "7-byte chunks, len {len}");

        // One update_range call with a nonzero offset into a larger
        // buffer (the Java Update(byte[], offset, length) shape).
        let mut padded = vec![0xaau8; 3];
        padded.extend_from_slice(&data);
        let mut h = Md5::new();
        h.update_range(&padded, 3, len);
        assert_eq!(h.finalize(), expected, "offset update, len {len}");
        assert_eq!(h.count(), len as u64);
    }
}

#[test]
fn million_a() {
    // The classic large-input vector: 1,000,000 repetitions of 'a'.
    let data = vec![b'a'; 1_000_000];
    assert_eq!(md5_hex(&data), "7707d6ae4e027c70eea2a935c2296f21");

    // Same bytes streamed in 65536-byte chunks — the chunk size the
    // Java Update uses when calling the native transform.
    let mut h = Md5::new();
    for chunk in data.chunks(65_536) {
        h.update(chunk);
    }
    assert_eq!(h.finalize_hex(), "7707d6ae4e027c70eea2a935c2296f21");
}

#[test]
fn large_streaming_consistency() {
    // 1 MiB of pseudo-random data: one-shot vs irregular chunking.
    let data = sample_bytes(1 << 20);
    let expected = md5(&data);
    let mut h = Md5::new();
    let mut pos = 0;
    let mut step = 1usize;
    while pos < data.len() {
        let end = core::cmp::min(pos + step, data.len());
        h.update(&data[pos..end]);
        pos = end;
        step = step * 2 + 1;
    }
    assert_eq!(h.finalize(), expected);
}

#[test]
fn transform_native_block_semantics() {
    // A single full block through transform_native must equal running
    // that block through a hasher whose padding lands in a second
    // block — cross-checked against the anchored one-shot path by
    // comparing states after manually chaining two blocks.
    let data = sample_bytes(128);
    let mut chained = INITIAL_STATE;
    transform_native(&mut chained, &data, 0, 128);

    let mut two_step = INITIAL_STATE;
    transform_native(&mut two_step, &data, 0, 64);
    transform_native(&mut two_step, &data, 64, 64);
    assert_eq!(chained, two_step);

    // Offset form: transforming a block embedded in a larger buffer.
    let mut embedded = vec![0u8; 10];
    embedded.extend_from_slice(&data[..64]);
    let mut via_offset = INITIAL_STATE;
    transform_native(&mut via_offset, &embedded, 10, 64);
    let mut direct = INITIAL_STATE;
    transform_native(&mut direct, &data, 0, 64);
    assert_eq!(via_offset, direct);

    // Lengths that are not a multiple of 64 transform only the whole
    // blocks: 65 bytes == 64 bytes, 127 bytes == 64 bytes.
    let mut s65 = INITIAL_STATE;
    transform_native(&mut s65, &data, 0, 65);
    assert_eq!(s65, direct);
    let mut s127 = INITIAL_STATE;
    transform_native(&mut s127, &data, 0, 127);
    assert_eq!(s127, direct);
}

#[test]
fn finalize_does_not_consume() {
    // Java Final() works on a copy of the state; the hasher must be
    // usable afterwards and produce the digest of the full stream.
    let mut h = Md5::new();
    h.update(b"abc");
    assert_eq!(h.finalize_hex(), "900150983cd24fb0d6963f7d28e17f72");
    h.update(b"abc");
    assert_eq!(h.finalize(), md5(b"abcabc"));
    // And reset() returns to the empty-message state.
    h.reset();
    assert_eq!(h.finalize_hex(), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(h.count(), 0);
}

#[test]
fn update_int_feeds_low_byte_only() {
    // Java Update(int) feeds (byte)(value & 0xff).
    let mut h = Md5::new();
    h.update_int(0x1_61); // 'a'
    h.update_int(0x1_62); // 'b'
    h.update_int(0x1_63); // 'c'
    assert_eq!(h.finalize_hex(), "900150983cd24fb0d6963f7d28e17f72");
}

#[test]
#[should_panic]
fn transform_native_out_of_range_panics() {
    // The native GetByteArrayRegion throws for an out-of-range region;
    // the Rust mirror panics.
    let mut state = INITIAL_STATE;
    transform_native(&mut state, b"short", 0, 64);
}

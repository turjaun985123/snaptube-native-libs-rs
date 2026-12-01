//! Deterministic tests on synthetic pixel buffers.
//!
//! Expected values are hand-computed from the recovered algorithm (see
//! README.md): grayscale weights 0.30/0.59/0.11, orthonormal DCT-II,
//! 8x8-block mean thresholding for pHash, truncated-int neighbour
//! comparison for dHash, and `gray >> 4` buckets for the color histogram.
//!
//! NOTE: written under a write-only rule — these tests have not been run
//! locally; they are executed by CI. Status: UNVERIFIED — awaiting CI.

use imagehash::{
    apply_dct, calc_color, calc_dhash, calc_phash, coefficient_matrices, distance, distance_u64,
    get_color_range, grayscale, hash_similarity,
};

/// Build an ARGB-style pixel word with the three weighted channels equal,
/// i.e. a gray pixel of intensity `v` (alpha byte unused by the library).
fn gray_pixel(v: u32) -> u32 {
    (v << 16) | (v << 8) | v
}

#[test]
fn gray_weights_match_rodata_constants() {
    // Bits 16..24 weighted 0.30, bits 8..16 weighted 0.59, bits 0..8 0.11.
    let px = [0x00ff_0000u32, 0x0000_ff00, 0x0000_00ff, 0x00ff_ffff, 0x0000_0000];
    let g = grayscale(&px, 1, 5);
    assert!((g[0] - 76.5).abs() < 1e-6, "hi channel: {}", g[0]);
    assert!((g[1] - 150.45).abs() < 1e-6, "mid channel: {}", g[1]);
    assert!((g[2] - 28.05).abs() < 1e-6, "lo channel: {}", g[2]);
    assert!((g[3] - 255.0).abs() < 1e-6, "white: {}", g[3]);
    assert_eq!(g[4], 0.0);
}

#[test]
fn coefficient_matrix_is_the_dct_basis() {
    let (c, t) = coefficient_matrices(32);
    // First row is 1/sqrt(32).
    let first = 1.0 / f64::sqrt(32.0);
    assert!((c[0] - first).abs() < 1e-15);
    assert!((c[31] - first).abs() < 1e-15);
    // c[1][0] = sqrt(2/32) * cos(pi/64) = 0.25 * cos(pi/64).
    let expect = 0.25 * f64::cos(std::f64::consts::PI / 64.0);
    assert!((c[32] - expect).abs() < 1e-15, "{} vs {}", c[32], expect);
    // The second matrix is the exact transpose of the first.
    for i in 0..32 {
        for j in 0..32 {
            assert_eq!(t[j * 32 + i], c[i * 32 + j]);
        }
    }
}

#[test]
fn dct_of_zero_is_zero_and_of_identity_is_identity() {
    let (c, t) = coefficient_matrices(32);
    let zero = vec![0.0f64; 32 * 32];
    assert!(apply_dct(&zero, &c, &t, 32).iter().all(|&x| x == 0.0));
    // C * I * C^T = I for the orthonormal DCT basis.
    let mut ident = vec![0.0f64; 32 * 32];
    for i in 0..32 {
        ident[i * 32 + i] = 1.0;
    }
    let out = apply_dct(&ident, &c, &t, 32);
    for i in 0..32 {
        for j in 0..32 {
            let expect = if i == j { 1.0 } else { 0.0 };
            assert!((out[i * 32 + j] - expect).abs() < 1e-9, "at {i},{j}");
        }
    }
}

#[test]
fn phash_of_black_is_all_zero() {
    // All DCT coefficients are 0.0, the mean is 0.0, and 0.0 > 0.0 is
    // false everywhere, so no bit is ever set.
    let img = [0u32; 32 * 32];
    assert_eq!(calc_phash(&img), [0; 8]);
}

#[test]
fn phash_is_deterministic_and_seventh_int_is_always_zero() {
    let mut img = [0u32; 32 * 32];
    img[0] = 0x00ff_ffff; // single white pixel at (0,0)
    let h1 = calc_phash(&img);
    let h2 = calc_phash(&img);
    assert_eq!(h1, h2, "identical images must hash identically");
    // Recovered quirk: the last bit group is never stored.
    assert_eq!(h1[7], 0);
    // A single bright pixel at the origin makes every 8x8 DCT coefficient
    // positive (products of positive first-column/first-row basis values),
    // scaled by the same positive gray value, so bits depend only on the
    // basis geometry: the whole first row of the block (factors
    // a0*aj <= 0.0442) lies below the block mean (~0.0559 of the scale),
    // hence out[0] (positions 1..8) is 0, while e.g. position (1,1)
    // (factor ~0.0624) is above the mean, so the hash is not all zero.
    assert_eq!(h1[0], 0);
    assert_ne!(h1, [0; 8]);
    // And it differs from the black image's hash.
    assert_ne!(h1, calc_phash(&[0u32; 32 * 32]));
}

#[test]
fn dhash_gradient_directions_are_hand_computed() {
    // Strictly increasing rows: left > right is false everywhere.
    let mut inc = [0u32; 9 * 8];
    // Strictly decreasing rows: left > right is true everywhere.
    let mut dec = [0u32; 9 * 8];
    for r in 0..8 {
        for c in 0..9 {
            inc[r * 9 + c] = gray_pixel((c * 20) as u32);
            dec[r * 9 + c] = gray_pixel(255 - (c * 20) as u32);
        }
    }
    assert_eq!(calc_dhash(&inc), [0; 8]);
    assert_eq!(calc_dhash(&dec), [255; 8]);
    assert_eq!(calc_dhash(&inc), calc_dhash(&inc));
    assert_ne!(calc_dhash(&inc), calc_dhash(&dec));
}

#[test]
fn color_histogram_hand_computed() {
    let black = [0u32; 32 * 32];
    let mut hist = calc_color(&black);
    assert_eq!(hist[0], 1024);
    assert!(hist[1..].iter().all(|&n| n == 0));

    let white = [0x00ff_ffffu32; 32 * 32];
    hist = calc_color(&white);
    assert_eq!(hist[15], 1024);
    assert!(hist[..15].iter().all(|&n| n == 0));

    // Left half black, right half white (per row).
    let mut half = [0u32; 32 * 32];
    for r in 0..32 {
        for c in 16..32 {
            half[r * 32 + c] = 0x00ff_ffff;
        }
    }
    hist = calc_color(&half);
    assert_eq!(hist[0], 512);
    assert_eq!(hist[15], 512);
}

#[test]
fn color_range_boundaries() {
    assert_eq!(get_color_range(0), 0);
    assert_eq!(get_color_range(31), 0);
    assert_eq!(get_color_range(32), 1);
    assert_eq!(get_color_range(63), 1);
    assert_eq!(get_color_range(64), 2);
    assert_eq!(get_color_range(191), 5);
    assert_eq!(get_color_range(192), 6);
    assert_eq!(get_color_range(224), 7);
    assert_eq!(get_color_range(255), 7);
    assert_eq!(get_color_range(256), -1);
}

#[test]
fn distance_u64_is_popcount_of_xor() {
    assert_eq!(distance_u64(0, 0), 0);
    assert_eq!(distance_u64(0xff, 0), 8);
    assert_eq!(distance_u64(u64::MAX, 0), 64);
    assert_eq!(distance_u64(0b1010, 0b0101), 4);
}

#[test]
fn hash_similarity_hand_computed() {
    let a = [0i32; 8];
    assert_eq!(hash_similarity(&a, &a), 1.0);
    // One differing bit out of 64: (64 - 1) / 64 = 0.984375 exactly.
    let mut b = [0i32; 8];
    b[3] = 1;
    assert_eq!(hash_similarity(&a, &b), 0.984375);
    // All 64 low bits differ: (64 - 64) / 64 = 0.
    let c = [0xffi32; 8];
    assert_eq!(hash_similarity(&a, &c), 0.0);
    // General form with an explicit total.
    assert_eq!(distance(&a, &b, 64, 8), 0.984375);
}

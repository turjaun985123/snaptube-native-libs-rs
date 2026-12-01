//! Pure-Rust, zero-dependency port of the hashing core of SnapTube's
//! `libimagehash.so` (arm64, 460,872 bytes), the native library behind the
//! Java/Kotlin class `com.dywx.imagehash.ImageHash`.
//!
//! Reverse-engineered statically (ELF census + Capstone disassembly of the
//! application functions + androguard parse of `classes2.dex`). See
//! `README.md` in this crate for the full RE notes and evidence.
//!
//! # What the original computes
//!
//! * **pHash** ([`calc_phash`]) — the only hash the APK's Java side actually
//!   calls. The caller scales the image to 32×32 first. The native code
//!   converts the 32×32 pixels to grayscale (`0.30 / 0.59 / 0.11`), applies an
//!   orthonormal 2-D DCT-II (`F = C · G · Cᵀ`, `N = 32`), takes the low
//!   frequency 8×8 block, computes the mean of its 63 AC coefficients, and
//!   packs `coeff > mean` bits MSB-first into an `int[8]`.
//! * **dHash** ([`calc_dhash`]) — exported by the `.so` but with no Java
//!   native declaration left in this APK. Grayscale 8 rows × 9 columns,
//!   one bit per horizontal neighbour pair, `bit = (left as int) >
//!   (right as int)`, packed MSB-first into an `int[8]`.
//! * **Color histogram** ([`calc_color`]) — also orphaned in this APK.
//!   Grayscale 32×32, a 16-bucket histogram of `gray / 16` in an `int[16]`.
//! * **Similarity** ([`hash_similarity`]) — `(64 − popcount(xor)) / 64`
//!   over two `int[8]` hashes. In the APK this is reimplemented in Java
//!   (`ImageHash.b([I[I)D`); the identical native `distance` export is
//!   orphaned.
//!
//! # Pixel format
//!
//! Pixels are `u32` words exactly as the native code reads them out of the
//! locked Android bitmap (`AndroidBitmap_lockPixels`): the byte at bits
//! 16..24 is weighted `0.30`, bits 8..16 are weighted `0.59`, and bits
//! 0..8 are weighted `0.11`. For an Android `ARGB_8888` pixel int
//! (`0xAARRGGBB`) those are R, G and B respectively; the alpha byte is
//! ignored. No scaling/resampling happens in this crate — the original
//! scales in Java/`Bitmap.createScaledBitmap` (or inside its JPEG path)
//! before calling the hash functions, and the native entry points simply
//! assume the contracted dimensions (32×32, or 9×8 for dHash) and read the
//! locked buffer linearly, ignoring the bitmap's real stride.
//!
//! # Faithful quirks (reproduced on purpose)
//!
//! * pHash never emits the DC bit, the first output int therefore holds
//!   only 7 hash bits, and the final group (DCT positions 56..63) is
//!   computed but never stored — `hash[7]` is always `0`.
//! * dHash compares grayscale values *after* truncating them to `int`
//!   (the native code uses `fcvtzs` before comparing).
//! * [`hash_similarity`] popcounts the full 32-bit xor of each element,
//!   exactly like the original, even though real hashes use ≤ 8 bits each.

#![forbid(unsafe_code)]

use std::f64::consts::PI;

/// Width/height of the square image [`calc_phash`] and [`calc_color`] read.
pub const SQUARE_SIZE: usize = 32;
/// Side of the low-frequency DCT block used by [`calc_phash`].
pub const PHASH_BLOCK: usize = 8;
/// Number of `i32` elements in a hash produced here (8 per hash).
pub const HASH_INTS: usize = 8;
/// Rows of the grayscale grid [`calc_dhash`] reads.
pub const DHASH_ROWS: usize = 8;
/// Columns of the grayscale grid [`calc_dhash`] reads (one wider than the
/// number of comparison bits per row).
pub const DHASH_COLS: usize = 9;
/// Number of buckets returned by [`calc_color`].
pub const COLOR_BUCKETS: usize = 16;

// Grayscale weights, as stored in the original's `.rodata`
// (0x5c318 = 0.59, 0x5c320 = 0.11) and baked in as immediates (0.30).
const W_HI: f64 = 0.30; // bits 16..24 of the pixel word
const W_MID: f64 = 0.59; // bits  8..16 of the pixel word
const W_LO: f64 = 0.11; // bits  0..8  of the pixel word

/// Grayscale value of one pixel word, with the original's exact operand
/// order: `(hi * 0.30 + mid * 0.59) + lo * 0.11`.
///
/// Native: `rgbToGray(void*, double*, int, int)` @ 0x14b08 (also inlined
/// into the internal `calcPHash` @ 0x14c6c).
fn gray_of(pixel: u32) -> f64 {
    let hi = f64::from((pixel >> 16) & 0xff);
    let mid = f64::from((pixel >> 8) & 0xff);
    let lo = f64::from(pixel & 0xff);
    (hi * W_HI + mid * W_MID) + lo * W_LO
}

/// Convert `rows * cols` pixel words to grayscale doubles, row-major.
///
/// Port of `rgbToGray`: the native loops `rows` rows of `cols` pixels and
/// indexes the pixel buffer linearly (row stride = `cols` pixels).
///
/// # Panics
/// Panics if `pixels` or `out` does not have exactly `rows * cols` elements.
pub fn rgb_to_gray(pixels: &[u32], out: &mut [f64], rows: usize, cols: usize) {
    assert_eq!(pixels.len(), rows * cols, "pixel buffer size mismatch");
    assert_eq!(out.len(), rows * cols, "gray buffer size mismatch");
    for (dst, &px) in out.iter_mut().zip(pixels.iter()) {
        *dst = gray_of(px);
    }
}

/// Allocating convenience wrapper around [`rgb_to_gray`].
pub fn grayscale(pixels: &[u32], rows: usize, cols: usize) -> Vec<f64> {
    let mut out = vec![0.0; rows * cols];
    rgb_to_gray(pixels, &mut out, rows, cols);
    out
}

/// Build the two DCT coefficient matrices of the original's
/// `coefficient(double*, double*, int)` @ 0x1484c for size `n`, returning
/// `(c, c_transpose)`, both row-major `n * n`:
///
/// * `c[0][j] = 1 / sqrt(n)`
/// * `c[i][j] = sqrt(2 / n) * cos(((j + 0.5) * i * PI) / n)` for `i >= 1`
/// * `c_transpose` is the exact transpose (the original stores the same
///   values transposed into the second matrix).
///
/// The JNI `init()` entry point precomputes these for `n = 32` into two
/// 8 KiB globals (`quotient` @ 0x74040 and `quotientT` @ 0x76040).
pub fn coefficient_matrices(n: usize) -> (Vec<f64>, Vec<f64>) {
    let mut c = vec![0.0f64; n * n];
    let nf = n as f64;
    let first = 1.0 / nf.sqrt();
    let scale = (2.0 / nf).sqrt();
    for j in 0..n {
        c[j] = first;
    }
    for i in 1..n {
        for j in 0..n {
            let angle = ((j as f64 + 0.5) * i as f64 * PI) / nf;
            c[i * n + j] = scale * angle.cos();
        }
    }
    let mut t = vec![0.0f64; n * n];
    for i in 0..n {
        for j in 0..n {
            t[j * n + i] = c[i * n + j];
        }
    }
    (c, t)
}

/// Row-major square matrix product `out = a * b` for `n * n` matrices,
/// with the accumulation over `k` in ascending order.
///
/// Port of `matrixMultiply(const double*, const double*, double*, int)`
/// @ 0x14958.
///
/// # Panics
/// Panics if any slice does not have exactly `n * n` elements.
pub fn matrix_multiply(a: &[f64], b: &[f64], out: &mut [f64], n: usize) {
    assert_eq!(a.len(), n * n, "left matrix size mismatch");
    assert_eq!(b.len(), n * n, "right matrix size mismatch");
    assert_eq!(out.len(), n * n, "output matrix size mismatch");
    for i in 0..n {
        for j in 0..n {
            let mut sum = 0.0f64;
            for k in 0..n {
                sum += a[i * n + k] * b[k * n + j];
            }
            out[i * n + j] = sum;
        }
    }
}

/// Apply the separable 2-D DCT: `out = coeff * input * coeff_transpose`.
///
/// Port of `applyDCT(double*, double*, double*, double*, int)` @ 0x149d4,
/// which inlines the two matrix multiplications in the same order.
pub fn apply_dct(input: &[f64], coeff: &[f64], coeff_transpose: &[f64], n: usize) -> Vec<f64> {
    let mut tmp = vec![0.0f64; n * n];
    matrix_multiply(coeff, input, &mut tmp, n);
    let mut out = vec![0.0f64; n * n];
    matrix_multiply(&tmp, coeff_transpose, &mut out, n);
    out
}

/// Compute the perceptual hash of a 32×32 image: an `i32` array of 8
/// elements holding 55 meaningful bits (see the crate docs for why).
///
/// Port of the internal `calcPHash(void*, int*, double*, double*, int,
/// int)` @ 0x14c6c, called by the JNI entry
/// `Java_com_dywx_imagehash_ImageHash_calcPHash` @ 0x15200 with
/// `(pixels, out, quotient, quotientT, 32, 8)`.
///
/// Algorithm, exactly as disassembled:
///
/// 1. Grayscale the 32×32 pixels ([`gray_of`]).
/// 2. `F = C * G * Cᵀ` with the [`coefficient_matrices`] of `n = 32`.
/// 3. `mean = (sum of the 8×8 top-left block of F − F[0][0]) / 63`,
///    summed in row-major order.
/// 4. Walk the 8×8 block in row-major order. Position (0,0) emits no bit.
///    Every other position emits `1` if `F[pos] > mean`, else `0`, packed
///    MSB-first (`acc = (acc << 1) | bit`). A group is stored to the next
///    output int once 8 positions have been counted (the DC position
///    counts towards the first group, so `out[0]` holds only 7 bits).
///    The last group (positions 56..63) is never stored, so `out[7]`
///    remains `0`.
///
/// # Panics
/// Panics if `pixels` does not have exactly `32 * 32` elements.
pub fn calc_phash(pixels: &[u32]) -> [i32; HASH_INTS] {
    assert_eq!(
        pixels.len(),
        SQUARE_SIZE * SQUARE_SIZE,
        "pHash needs a 32x32 pixel buffer"
    );
    let gray = grayscale(pixels, SQUARE_SIZE, SQUARE_SIZE);
    let (coeff, coeff_t) = coefficient_matrices(SQUARE_SIZE);
    let dct = apply_dct(&gray, &coeff, &coeff_t, SQUARE_SIZE);

    // Mean of the AC coefficients of the 8x8 block: sum the whole block in
    // row-major order, subtract the DC term, divide by 8*8 - 1 = 63.
    let mut sum = 0.0f64;
    for i in 0..PHASH_BLOCK {
        for j in 0..PHASH_BLOCK {
            sum += dct[i * SQUARE_SIZE + j];
        }
    }
    let mean = (sum - dct[0]) / ((PHASH_BLOCK * PHASH_BLOCK - 1) as f64);

    // Bit packing, mirroring the native counters exactly: `count` counts
    // positions (including the DC position), a group is flushed when the
    // *next* position arrives with count == 8, and there is no final flush.
    let mut out = [0i32; HASH_INTS];
    let mut acc: i32 = 0;
    let mut count: usize = 0;
    let mut idx: usize = 0;
    for i in 0..PHASH_BLOCK {
        for j in 0..PHASH_BLOCK {
            if i == 0 && j == 0 {
                count += 1;
                continue;
            }
            if count == PHASH_BLOCK {
                out[idx] = acc;
                idx += 1;
                acc = 0;
                count = 0;
            }
            count += 1;
            acc = (acc << 1) | i32::from(dct[i * SQUARE_SIZE + j] > mean);
        }
    }
    out
}

/// Compute the difference hash of a 9-wide × 8-tall image.
///
/// Port of the JNI entry `Java_com_dywx_imagehash_ImageHash_calcDHash`
/// @ 0x15380 (no Java declaration survives in this APK; see README). It
/// grayscales an 8×9 grid with [`rgb_to_gray`], then for each row emits 8
/// bits, `bit = (gray[row][col] as i32) > (gray[row][col + 1] as i32)` —
/// note the truncation to `i32` *before* comparing — packed MSB-first, one
/// output int per row.
///
/// # Panics
/// Panics if `pixels` does not have exactly `9 * 8` elements.
pub fn calc_dhash(pixels: &[u32]) -> [i32; HASH_INTS] {
    assert_eq!(
        pixels.len(),
        DHASH_ROWS * DHASH_COLS,
        "dHash needs a 9x8 pixel buffer"
    );
    let gray = grayscale(pixels, DHASH_ROWS, DHASH_COLS);
    let mut out = [0i32; HASH_INTS];
    for (row, slot) in out.iter_mut().enumerate() {
        let base = row * DHASH_COLS;
        let mut acc: i32 = 0;
        for col in 0..DHASH_COLS - 1 {
            let left = gray[base + col] as i32;
            let right = gray[base + col + 1] as i32;
            acc = (acc << 1) | i32::from(left > right);
        }
        *slot = acc;
    }
    out
}

/// Compute the 16-bucket grayscale histogram of a 32×32 image.
///
/// Port of the JNI entry `Java_com_dywx_imagehash_ImageHash_calcColor`
/// @ 0x156b0 (orphaned in this APK; see README). Each pixel's grayscale
/// value is truncated to `i32`; the bucket is `value >> 4` (with the
/// native rounding adjustment for negative values, which cannot occur
/// for real pixel data) and the bucket count is incremented. Values
/// whose `(value + 31) as u32 < 16` are skipped by the native code; that
/// range is unreachable for grayscale values in `0.0..=255.0` and is
/// reproduced here for fidelity.
///
/// # Panics
/// Panics if `pixels` does not have exactly `32 * 32` elements.
pub fn calc_color(pixels: &[u32]) -> [i32; COLOR_BUCKETS] {
    assert_eq!(
        pixels.len(),
        SQUARE_SIZE * SQUARE_SIZE,
        "calcColor needs a 32x32 pixel buffer"
    );
    let gray = grayscale(pixels, SQUARE_SIZE, SQUARE_SIZE);
    let mut hist = [0i32; COLOR_BUCKETS];
    for &g in &gray {
        let v = g as i32;
        // Native skip test: (v + 31) unsigned-below 16.
        if (v.wrapping_add(31) as u32) < 16 {
            continue;
        }
        let adjusted = if v < 0 { v + 15 } else { v };
        let bucket = adjusted >> 4;
        if (0..COLOR_BUCKETS as i32).contains(&bucket) {
            hist[bucket as usize] += 1;
        }
    }
    hist
}

/// Map an intensity value to a coarse range 0..=7 (or -1 above 255).
///
/// Port of `getColorRange(int)` @ 0x15674, an exported helper that no
/// other application function in this build calls:
///
/// * `value < 32` (unsigned) → `0`
/// * 32..64 → 1, 64..96 → 2, …, 192..224 → 6, 224..256 → 7
/// * anything else (including negative inputs, via the unsigned
///   comparisons) → `-1`
pub fn get_color_range(value: i32) -> i32 {
    if (value as u32) < 32 {
        return 0;
    }
    let aligned = value & !31;
    let offset = aligned - 32;
    if (offset as u32) < 192 {
        return (offset >> 5) + 1;
    }
    if aligned == 224 {
        7
    } else {
        -1
    }
}

/// Hamming distance between two 64-bit hashes.
///
/// Port of `distance(unsigned long long, unsigned long long)` @ 0x15038,
/// a SWAR popcount of `a ^ b`.
pub fn distance_u64(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// General form of the native `distance(const int*, const int*, int,
/// int)` @ 0x14f30: returns `(total − differing_bits) / total` as an
/// `f64`, where `differing_bits` is the popcount of the xor of the first
/// `count` element pairs (equal elements contribute 0). Despite the
/// name this is a *similarity* in `(-inf, 1.0]`, `1.0` for identical
/// inputs.
///
/// # Panics
/// Panics if either slice has fewer than `count` elements.
pub fn distance(a: &[i32], b: &[i32], total: i32, count: usize) -> f64 {
    assert!(a.len() >= count && b.len() >= count, "hash too short");
    let mut differing: i32 = 0;
    for i in 0..count {
        if a[i] != b[i] {
            differing += (a[i] ^ b[i]).count_ones() as i32;
        }
    }
    (f64::from(total) - f64::from(differing)) / f64::from(total)
}

/// Similarity of two `int[8]` hashes as used by the library:
/// `distance(a, b, 64, 8)` — the exact call the JNI
/// `Java_com_dywx_imagehash_ImageHash_distance` @ 0x152e8 makes (and the
/// same formula the APK's Java side reimplements in `ImageHash.b`).
pub fn hash_similarity(a: &[i32; HASH_INTS], b: &[i32; HASH_INTS]) -> f64 {
    distance(a, b, 64, HASH_INTS)
}

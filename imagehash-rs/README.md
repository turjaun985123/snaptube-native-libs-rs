# imagehash-rs

A pure-Rust, zero-dependency port of the hashing core of SnapTube's
**`libimagehash.so`** — the native library behind
`com.dywx.imagehash.ImageHash`, used by the app's similar-photo scanner.

Reverse-engineered statically from the SnapTube APK (ELF census, Capstone
disassembly of the application functions, androguard parse of
`classes2.dex`). Nothing was executed. No `unsafe`
(`#![forbid(unsafe_code)]`), no crates.

> **Verification status: UNVERIFIED — awaiting CI.**
> Written in write-only mode under a user rule (no local builds/tests).
> The tests in `tests/` were written but **not run**; `cargo test` /
> `cargo clippy` results will come from GitHub Actions.

## 1. ELF census (arm64)

- `lib/arm64-v8a/libimagehash.so` — **460,872 bytes**, ELF64 AArch64,
  stripped, BuildID `fd7cab152fcb9ee293ba49f0112e0273749713fd`,
  Android NDK r21e / clang 9.0.9 (`.comment`, `.note.android.ident`).
  A 32-bit build (326 KB) ships in `lib/armeabi-v7a/` with the same exports.
- SONAME: `libimagehash.so` (matches the shipped file name).
- NEEDED: `libjnigraphics.so` (AndroidBitmap), `liblog.so`, `libm.so`,
  `libdl.so`, `libc.so` — everything else is statically linked.
- 645 dynsyms. The bulk is **libjpeg-turbo** (strings: *"Copyright (C)
  1991-2022 The libjpeg-turbo Project"*, full `jpeg_*`/`jsimd_*` NEON
  symbol set) plus libc++ (`std::__ndk1`) runtime symbols. The
  application code is a thin layer at `0x1484c–0x15e00`.
- No upstream perceptual-hash library fingerprint (no name/version
  strings) was found in the binary: the app layer appears to be a small
  bespoke C++ implementation (global names `quotient` / `quotientT` /
  `bitmapHelper` survive in dynsym) built for the `com.dywx` (Dayuwuxian)
  codebase, on top of stock libjpeg-turbo used only for JPEG decoding.

### Application exports (dynsym, arm64)

| Address | Size | Symbol |
|--------:|-----:|--------|
| 0x1484c | 268 | `coefficient(double*, double*, int)` |
| 0x14958 | 124 | `matrixMultiply(const double*, const double*, double*, int)` |
| 0x149d4 | 308 | `applyDCT(double*, double*, double*, double*, int)` |
| 0x14b08 | 356 | `rgbToGray(void*, double*, int, int)` |
| 0x14c6c | 708 | `calcPHash(void*, int*, double*, double*, int, int)` (internal) |
| 0x14f30 | 264 | `distance(const int*, const int*, int, int)` |
| 0x15038 | 56 | `distance(unsigned long long, unsigned long long)` |
| 0x15070 | 376 | `JNI_OnLoad` |
| 0x151e8 | 24 | `Java_com_dywx_imagehash_ImageHash_init` |
| 0x15200 | 232 | `Java_com_dywx_imagehash_ImageHash_calcPHash` |
| 0x152e8 | 152 | `Java_com_dywx_imagehash_ImageHash_distance` |
| 0x15380 | 756 | `Java_com_dywx_imagehash_ImageHash_calcDHash` |
| 0x15674 | 60 | `getColorRange(int)` |
| 0x156b0 | 344 | `Java_com_dywx_imagehash_ImageHash_calcColor` |
| 0x15808 | 184 | `generateBitmap(JNIEnv*, int, int)` (internal) |
| 0x1595c | 36 | `createScaledBitmap(JNIEnv*, jobject, int, int)` (internal) |
| 0x15980 | 404 | `decodeJPEG(const char*, unsigned char**, int*, int*, int*)` |
| 0x15b74 | 652 | `Java_com_dywx_imagehash_ImageHash_createBitmap` |
| 0x74040 | 8192 | `quotient` (.bss — DCT matrix, filled by `init`) |
| 0x76040 | 8192 | `quotientT` (.bss — its transpose) |
| 0x78040 | 40 | `bitmapHelper` (.bss — cached Bitmap class/method refs) |

`JNI_OnLoad` returns `JNI_VERSION_1_6` (0x00010006) and caches global
refs + method IDs for `android/graphics/Bitmap.createBitmap`,
`Bitmap$Config.valueOf` and `Bitmap.createScaledBitmap` (class/method
name strings at `.rodata` 0x5c330–0x5c436) into `bitmapHelper`.

## 2. Algorithm identification (evidence)

**Verdict: classic DCT perceptual hash (pHash) + difference hash
(dHash), both returning `int[8]`, plus a grayscale histogram helper.**
Evidence, not naming-by-guesswork:

- The JNI names themselves (`calcPHash`, `calcDHash`), and helper names
  `applyDCT`, `coefficient`, `rgbToGray` in dynsym.
- `coefficient` @ 0x1484c builds, for size *N*: row 0 = `1/sqrt(N)`
  (fsqrt/fdiv sequence), and `sqrt(2/N) * cos(((j+0.5) * i * π) / N)`
  for `i ≥ 1` — the orthonormal DCT-II basis. The π constant is the
  double at `.rodata` 0x5c310 (3.141592653589793); the only libm import
  the app layer needs is `cos`.
- `applyDCT` computes `out = C · G · Cᵀ` (two matrix multiplications);
  `init()` precomputes both matrices for **N = 32**.
- `rgbToGray` weights are the doubles **0.30 / 0.59 / 0.11**
  (`.rodata` 0x5c318 = 0.59, 0x5c320 = 0.11, 0.30 as an immediate) —
  applied to pixel-word bits 16..24, 8..16, 0..8 respectively.
- pHash thresholding (internal `calcPHash` @ 0x14c6c): mean of the
  8×8 low-frequency block's AC coefficients, `(block_sum − DC) / 63`,
  bit = `coeff > mean`.
- dHash (@ 0x15380): grayscale 8 rows × 9 cols via `rgbToGray(pixels,
  out, 8, 9)`, bit = `(int)left > (int)right` per horizontal pair.
- `distance` @ 0x14f30 / JNI @ 0x152e8: similarity
  `(64 − popcount(xor over 8 ints)) / 64`, returned as `double`.
  `distance(u64, u64)` @ 0x15038 is a SWAR popcount of the xor.
- JPEG input path: `decodeJPEG` uses libjpeg-turbo
  (`jpeg_CreateDecompress` v62 struct size 632, `jpeg_stdio_src`,
  `out_color_space = 12` = JCS_EXT_RGBA, `jpeg_read_scanlines`) — i.e.
  the library can decode a JPEG file to raw RGBA itself.

### Recovered quirks (all reproduced in the port)

1. **pHash bit packing is off-by-one.** The DC position (0,0) increments
   the bit counter but emits no bit; groups flush when the *next*
   position arrives with count == 8. Net effect: `out[0]` holds only
   7 bits (DCT positions 1..7), `out[1..7)` hold positions 8..55, the
   final group (positions 56..63) is computed and **dropped**, and
   `out[7]` is always 0. The hash therefore carries 55 meaningful bits,
   not 64.
2. The JNI hash wrappers never check the bitmap's real dimensions or
   stride: they `AndroidBitmap_getInfo` only to test success, then read
   the locked pointer linearly assuming exactly 32×32 (pHash /
   calcColor) or 9×8 (dHash) pixels.
3. dHash truncates the grayscale doubles to `int` (`fcvtzs`) *before*
   comparing neighbours, so fractional differences are invisible.
4. `calcColor` @ 0x156b0 is misnamed in effect: it histograms the
   *grayscale* values of a 32×32 image into 16 buckets (`gray >> 4`,
   with a rounding tweak for negatives) and returns `int[16]`.
   `getColorRange(int)` @ 0x15674 (0..7 ranges, −1 above 255) is an
   exported helper with no caller inside this build.
5. `createBitmap(String, int, int, boolean)` ignores its `int`/`boolean`
   arguments: it JPEG-decodes at native size, copies the pixels into a
   fresh `ARGB_8888` bitmap, and always returns
   `Bitmap.createScaledBitmap(bmp, 32, 32, true)`.
6. JNI `distance` leaks both `GetIntArrayElements` arrays (no release
   call in the function).

## 3. Java/Kotlin surface (classes2.dex, `com.dywx.imagehash.ImageHash`)

Kotlin `object ImageHash` (singleton in field `a`), loaded with
`System.loadLibrary`-equivalent custom loader for `"imagehash"` in
`<clinit>`. Declared native methods — **only three**:

```java
private native int[] calcPHash(android.graphics.Bitmap bmp);        // (Landroid/graphics/Bitmap;)[I
private native android.graphics.Bitmap createBitmap(String path, int w, int h, boolean z);
private native void init();
```

The other three JNI exports — `calcDHash`, `calcColor`, `distance` —
have **no native declaration in any of the APK's dex files** (the
strings `calcDHash`/`calcColor` occur only inside the `.so`). They are
orphaned in this build: compiled into the library, unreachable from the
shipped Java code. The similarity formula survives on the Java side
instead: `ImageHash.b(int[], int[])` computes exactly
`(64 − Σ Integer.bitCount(a[i]^b[i])) / 64` in Java, returning 0.0 for
null or length-mismatched arrays.

Public Java API (obfuscated names are the real dex names):

| Dex method | Meaning |
|---|---|
| `e()Z` | calls native `init()`, returns true |
| `c(String)[I` | **getImageHash**: if path ends `.jpg`/`.jpeg` (case-insens.) → native `createBitmap(path, 32, 32, true)` then `calcPHash`; on any exception → falls back to `d(path)`; non-JPEG → `d(path)` directly; failures → empty `int[]` |
| `d(String)[I` | `BitmapFactory`-decode via `g(path, 32, 32)` (inSampleSize halving + `createScaledBitmap(...,32,32,true)`), then `calcPHash` |
| `b([I[I)D` | hash similarity (Java reimplementation, above) |
| `f(String)Z` | is-JPEG filename test |
| `g(String,II)Bitmap` | sampled decode + scale helper |
| `a()V` | evict the bitmap `LruCache` (`ImageHash$a`, sized maxMemory/8 KB, recycles evicted bitmaps) |

Static config fields whose use lives outside the native code:
`b: long[] = [1, 3, 224, 224]`, `c: long[] = [1, 512]`,
`d: float[] = [125.307, 122.961, 113.857]`,
`e: float[] = [0.01938, 0.01967, 0.01951]` (plausibly reference
colour statistics for the scanner; not read by any native function).

**Caller:** `com.dayuwuxian.clean.photo.scan.SimilarPhotoScanManager`
(classes2.dex) — calls `ImageHash.e()` (init), `ImageHash.c(path)` per
photo, `ImageHash.b(h1, h2)` to score pairs, and `ImageHash.a()` to
flush the cache when a similar-photo scan finishes. This is a
duplicate/similar-photo finder for a cleaner app bundled into SnapTube.

## 4. What the Rust port covers — and does not

Covered (`src/lib.rs`, all pure Rust over `&[u32]` pixel words):

- `rgb_to_gray` / `grayscale` — exact weights and operand order.
- `coefficient_matrices`, `matrix_multiply`, `apply_dct` — the DCT
  machinery, generic in `n` (the original is used at n = 32).
- `calc_phash` — bit-exact algorithm including the packing quirk
  (§2.1); input must be exactly 32×32 pixels (panics otherwise, where
  the original would read out of bounds).
- `calc_dhash` — 9×8 input, truncated-int comparisons.
- `calc_color` — 32×32 input, 16-bucket grayscale histogram.
- `get_color_range`, `distance_u64`, `distance`, `hash_similarity`.

Not covered (out of scope for a pixel-buffer port, by design):

- Android/JNI glue: `AndroidBitmap_*`, bitmap creation/scaling
  (`createBitmap`, `generateBitmap`, `createScaledBitmap`) — scaling to
  32×32 / 9×8 is the caller's job, exactly as in the original design.
- JPEG decoding (`decodeJPEG` / libjpeg-turbo): use any JPEG decoder to
  obtain pixels; the hash functions are decoder-agnostic.
- The Java-side `LruCache`, file-path dispatch (`c`/`d`/`g`) and the
  Java similarity wrapper's null/length guards.

## 5. Tests

`tests/hash_tests.rs` — deterministic, hand-computed expectations on
synthetic buffers: grayscale weights vs the `.rodata` constants; DCT
basis values and orthonormality (`C·I·Cᵀ = I`); pHash of a black image
is all-zero; pHash of a single white origin pixel (all-positive 8×8
block ⇒ first-row bits below the mean ⇒ `out[0] == 0`, hash non-zero,
`out[7] == 0` quirk); dHash of increasing/decreasing gradients is
`[0;8]` / `[255;8]`; color histogram of black/white/half images;
`getColorRange` boundaries; popcount and similarity fractions
(63/64 = 0.984375 etc.).

**Status: UNVERIFIED — awaiting CI** (tests written, not run locally,
per the write-only rule above).

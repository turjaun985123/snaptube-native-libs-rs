# mp3cvt-rs

A pure-Rust, zero-dependency port of SnapTube's **`libmp3cvt.so`** — the
native library that converts downloaded M4A/AAC audio to MP3 and reads /
writes M4A metadata for the Android app.

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the user's standing rule for this project, no local builds or
> tests were run. The tests in `tests/` were written with the crate and
> will be executed by GitHub Actions. Nothing below claims a passing
> test run.

Reverse-engineered statically from SnapTube **7.69.1**
(`com.snaptube.premium`): ELF census with `readelf`, Capstone disassembly
of the JNI entry points, and a hand-written DEX parser over
`classes5.dex` (androguard was not available in the analysis
environment, so the DEX class/method tables were parsed directly).
Nothing was executed — the `.so` and the APK were never run.

## 1. ELF census (arm64 primary)

- `lib/arm64-v8a/libmp3cvt.so` — **699,864 bytes**, ELF64 AArch64,
  stripped, BuildID `d0bde2c6911ddbb83876d9dcab2441ac2a6cf171`.
- `lib/armeabi-v7a/libmp3cvt.so` — 432 KB, ELF32 ARM, same 10 JNI
  exports (e.g. `convertM4aToMp3` at `0x4d7c5`, 196 bytes).
- SONAME: `libmp3cvt.so` (an internal log string also names an older
  `libm4a2mp3.so`). NEEDED: only `liblog.so`, `libm.so`, `libc.so`,
  `libdl.so` — everything else is statically linked.
- 796 dynamic symbols / 535 functions: a C++ application layer over
  three statically linked C libraries (below). No FFmpeg symbols or
  `Lavf`/`Lavc` strings anywhere.

## 2. JNI exports (arm64)

| Address | Size | Export |
|--------:|-----:|--------|
| `0x7ec28` | 296 | `Java_com_snaptube_taskManager_M4a2Mp3Task_convertM4aToMp3` |
| `0x7ed50` | 20 | `Java_com_snaptube_taskManager_M4a2Mp3Task_cancelConvert` |
| `0x7ed64` | 128 | `JNI_OnLoad` |
| `0x7ede4` | 76 | `JNI_OnUnload` |
| `0x7f0ac` | 1196 | `Java_com_snaptube_taskManager_M4ANativeLib_writeM4aMetadata` |
| `0x7f7d0` | 372 | `Java_com_snaptube_taskManager_M4ANativeLib_writeM4aLyrics` |
| `0x7f944` | 1336 | `Java_com_snaptube_taskManager_M4ANativeLib_readM4aMetadata` |
| `0x7ff18` | 236 | `Java_com_snaptube_taskManager_M4ANativeLib_readM4aLyrics` |
| `0x80004` | 1296 | `Java_com_snaptube_taskManager_M4ANativeLib_readM4aMetadataByFD` |
| `0x80514` | 1140 | `Java_com_snaptube_taskManager_M4ANativeLib_writeM4aMetadataByFD` |
| `0x80988` | 44 | `Java_com_snaptube_taskManager_M4ANativeLib_isDashFormat` |
| `0x809b4` | 104 | `Java_com_snaptube_taskManager_M4ANativeLib_convertDASH2MPEG` |

`JNI_OnLoad` stores the `JavaVM*`, constructs a `MyTranscodeCallback`
(0x18 bytes) and the process-wide `transcode::Transcode` singleton
(0x40 bytes, constructed with that callback), and returns
`0x00010002` (JNI 1.2). There is no `RegisterNatives` — all bindings
are name-mangled JNI exports.

## 3. Java/Kotlin calling side (`classes5.dex`, parsed directly)

```java
package com.snaptube.taskManager;

public class M4a2Mp3Task {              // fields: bitrate, isCanceled,
                                        // listener, m4aFilePath,
                                        // m4aFileSizeBeforeConvert,
                                        // mp3FilePath, referer, token,
                                        // static AtomicLong sToken,
                                        // static boolean supported,
                                        // static final int MP3_PREFER_BITRATE
                                        // (value not recovered)
    public M4a2Mp3Task(String, String, int, String)
    private native boolean convertM4aToMp3(long, String, String, int)  // (JLjava/lang/String;Ljava/lang/String;I)Z
    private native void cancelConvert(long)                            // (J)V
    public void run()
    public void cancel()
    public void onConvertComplete(int, int, int, int, int, int)        // (IIIIII)V — callback from native
    public void onConvertProgress(int)                                 // (I)V     — callback from native
    public static boolean isSupported()
    public void setListener(M4a2Mp3Task$a)
}
interface M4a2Mp3Task$a { void a(boolean); void b(int); }   // complete / progress

public class M4ANativeLib {             // static String LIB_NAME (="mp3cvt", from dex strings),
                                        // TAG, static boolean supported
    private static native long convertDASH2MPEG(String, String)        // (Ljava/lang/String;Ljava/lang/String;)J
    public  static native boolean isDashFormat(String)                 // (Ljava/lang/String;)Z
    private static native MediaMetadataCompat$Builder readM4aMetadata(String, boolean, boolean, int, int)
    private static native MediaMetadataCompat$Builder readM4aMetadataByFD(int, boolean, boolean, int, int)
    private static native boolean writeM4aMetadata(String, MediaMetadataCompat)
    private static native boolean writeM4aMetadataByFD(int, MediaMetadataCompat)
    // plus non-native wrappers: convertDASHM4A, loadM4aMetadata(ByFd),
    // storeM4aMetadata(ByFD), isSupported, and the reflective helpers
    // createBitmap([BII)Landroid/graphics/Bitmap; and
    // getBitmapByteArray(Landroid/graphics/Bitmap;)[B used by native code.
}
```

**Lyrics discrepancy (stated, not papered over):** the `.so` exports
`readM4aLyrics` / `writeM4aLyrics` JNI functions, but a full scan of
every DEX's native methods found **no matching `native` declarations**
in 7.69.1. They are most plausibly vestigial exports from an earlier
version; in this build lyrics ride inside the metadata path (`©lyr`).

## 4. Recovered native flow — `convertM4aToMp3`

From the 296-byte JNI body and its callees:

1. JNI args: `x2` = token (`jlong`), `x3`/`x4` = src/dst `jstring`s
   (via `GetStringUTFChars`, vtable `0x548`), `w5` = bitrate. It logs
   `src: %s, dst: %s, bitrate: %d`, then calls the singleton's
   `Transcode::trans(long, char*, char*, int) -> bool` and returns
   `result & 1`. It also installs the calling object into the global
   callback context (used for the progress/complete callbacks).
2. `trans(long, char*, char*, int)` (204 B) builds a `ConvertParams`
   (src at `+0x24`, dst at `+0x22c`, each a 520-byte buffer; bitrate
   at `+0x434`) and **clamps the bitrate**: default 128; the requested
   value is kept only when `(bitrate - 8) as u32 < 0x139`, i.e.
   **8..=320 kbps**, otherwise 128 is used.
3. `trans(long, ConvertParams*)` (412 B) `fopen`s the source and reads
   8 bytes, comparing bytes 4..8 to `"ftyp"`.
   - Open failure → completion callback with code **1** and the
     `fopen` errno passed separately; returns `false`.
   - Not `ftyp` → completion callback with code **10**; returns `false`.
   - `ftyp` → `Transcode::transcodeMP4file(token, src, dst, …)`:
     a decode thread (`decoder::transMP4_thread`, FAAD2) feeds PCM to
     an encode thread (Shine) — log strings show the join protocol and
     a completion record formatted as
     `decode_error_code = %d, encode_error_code = %d, time_cost_sec = %d,
     is_canceled = %d, audio_duration = %d, fopen_errno = %d`
     (six integers, matching the shape of Java's
     `onConvertComplete(IIIIII)V`; the exact field-to-parameter mapping
     is inferred from this format string, not proven).
   - A sibling `Transcode::transcodeAACfile(char*, char*, int, int,
     float*, int, int, int)` exists for raw AAC input, and non-AAC
     audio is rejected with the log line `Error: not support aac`.
4. `cancelConvert` (20 B) is a tail call to
   `Transcode::cancel(token, false)`.
5. `convertDASH2MPEG` extracts both strings and returns
   `(jlong)(int) DASH2MPEG::convert(const char*, const char*)`, whose
   internals combine `mdat` payloads across `moof`s
   (`[combineMdat] …` log strings). Its exact return-value semantics
   were **not** recovered. `isDashFormat` forwards to
   `DASH2MPEG::isDashFormat(const char*) -> bool` (200 B).
   **Correction (REA audit, Ghidra decompile of
   `DASH2MPEG::isDashFormat` @ ELF `0x7cfa0`):** the function opens
   the file, seeks to offset 8, reads 4 bytes and returns
   `strcasecmp(bytes, "dash") == 0` — it tests whether the `ftyp`
   **major brand** equals `dash`, case-insensitively. It never looks
   for a `moof` box and never checks that bytes 4..8 say `ftyp`. An
   earlier revision of this README (and of the port) stated a
   "top-level `moof` present" definition, flagged at the time as an
   assumption; that definition was wrong in both directions and the
   port now implements the decompiled brand check exactly.

Key internal symbols (demangled): `transcode::Transcode::{trans,
transcodeMP4file, transcodeAACfile, onPrepareEncoder(const char*, int,
int, int), onDecodeDataReady(const short*, int), onDecodeProgress(int),
getTranscodeResult(int*, int*, int*), cancel(long, bool), onStop}`,
`MyTranscodeCallback::{onTranscodeComplete(int, int, long, bool, int,
int), onTranscodeProgress(int)}`, `M4AMeta::{readMeta, readMetaByFd,
writeMeta, writeMetaByFd}` over `mp4ff_metadata_t`, and the C++ box
classes `FtypBox / SttsBox / StszBox / StcoBox / StscBox` used by the
DASH combiner.

## 5. Embedded codec verdict (with evidence)

- **AAC decoder: FAAD2 — PROVEN.** Exported `NeAACDec{Open, Init,
  Init2, Decode, Decode2, Close, GetCapabilities, GetErrorMessage,
  SetConfiguration, GetCurrentConfiguration, PostSeekReset,
  AudioSpecificConfig}` plus `faad_*` internals (MDCT, SBR
  `sbrDecodeSingleFrame`, PS `ps_decode`, Huffman/ICS/LTP code) and
  its characteristic strings (`MAIN/LC/HE/SSR/LTP AAC`,
  `First SBR frame is not the same as first AAC frame`, …).
- **MP3 encoder: Shine — PROVEN; LAME — REFUTED.** The encoder API is
  entirely `shine_*` (`shine_initialise`, `shine_encode_buffer`,
  `shine_encode_buffer_interleaved`, `shine_flush`, `shine_close`,
  `shine_check_config`, `shine_find_bitrate_index`, …) with Shine's
  tables (`shine_huffman_table`, `shine_enwindow`,
  `shine_scale_fact_band_index`). No `lame_*` symbol or LAME version
  string exists in the binary. (Shine is a fixed-point MP3 encoder
  with LAME lineage, but the code here is Shine.)
- **MP4 container: mp4ff + custom C++ — PROVEN.** `mp4ff_*` (the
  FAAD2 project's MP4 library: `mp4ff_open_read`, `mp4ff_read_sample`,
  `mp4ff_meta_get_*`, …) plus SnapTube's own `M4AMeta`, box classes
  and `DASH2MPEG`.
- **Not FFmpeg.** No `avformat_*` / `avcodec_*` symbols (contrast with
  the sibling `libvideo_v1.so`, which is a trimmed static FFmpeg).

## 6. What the port covers

- `convert` — the pipeline API: `convert_m4a_to_mp3` (JNI mirror),
  `convert_with_codecs`, `probe_convertible`, `clamp_bitrate` with the
  recovered 8..=320/default-128 rule, token cancellation
  (`cancel_convert` / `is_cancelled` / `reset_token`), callback codes
  1 and 10 (`Error::callback_code`), and the `M4a2Mp3Task` /
  listener mirrors.
- `mp4` — MP4/M4A parsing in the sibling `libvideo-rs` design
  (reimplemented, not depended on): full sample tables
  (stsz/stts/ctts/stss/stsc/stco/co64), the `mp4a` sample entry and
  its `esds` AudioSpecificConfig (sample-rate/channel extraction),
  and `udta/meta/ilst` metadata (title, artist, …, lyrics via `©lyr`,
  cover bytes) — the read half of `M4ANativeLib`.
- `dash` — `is_dash_format` and `convert_dash_to_mpeg`: extracts the
  samples described by `moof/traf/tfhd/tfdt/trun` (+ `trex` defaults)
  and writes a plain MP4 with the same `stsd` and sample bytes.
  Returns the number of samples written (the original's `jlong`
  semantics were not recovered — see §4).
- **The codec cores — now implemented in pure Rust** (see §6a).
  `convert_m4a_to_mp3` runs them end to end; the `AacDecoder` /
  `Mp3Encoder` traits remain as substitution points.

### `parse_asc` notes (REA audit of `AudioSpecificConfigFromBitfile`, ELF `0x5170c`)

The field positions this port reads (audioObjectType @ bits 0–4,
samplingFrequencyIndex @ bits 5–8, channelConfiguration @ bits 9–12,
or @ bits 33–36 after an explicit rate) match the binary bit-for-bit.
Two audit findings concern what happens after the fields are read:

- **Mono forcing — implemented.** After parsing, the binary rewrites
  a channelConfiguration of 1 to 2:
  `if (param_2[0x10] == 1) param_2[0x10] = 2;`. `parse_asc` now
  applies the same rewrite, so a mono ASC reports 2 channels.
- **Explicit-frequency ASC (index 15) — deliberate deviation.** The
  binary *skips* the 24-bit explicit sampling frequency
  (`faad_flushbits_ex(ld, 0x18)`) and still assigns
  `samplingFrequency = get_sample_rate(15)`; what that lookup returns
  for index 15 was not recovered (if 0, the binary then fails with
  `0xfe`). This port instead returns the explicit 24-bit rate from
  the stream. That is more spec-correct, but it is **not** what the
  binary does; the deviation is kept deliberately and recorded here
  rather than silently matching an unrecovered downstream value.

## 6a. The codecs (implemented 2026-12-02)

Both codec cores are implemented in pure Rust, std-only, zero
dependencies, under the crate's `#![forbid(unsafe_code)]`. They were
developed against Python reference prototypes validated with the
system FFmpeg as the ground-truth oracle (FFmpeg decoded the
prototypes' output; the prototypes decoded FFmpeg's), then ported to
Rust line-for-line. The Rust code itself is **unverified until CI
runs the tests** (see the status note at the top).

### AAC-LC decoder (`src/aac.rs`, tables in `src/aac_tables.rs`)

FAAD2's role, for the Low Complexity profile: Huffman spectral
decoding (books 1–11 + the scalefactor book), section/scalefactor
parsing, pulse data, PNS (spec LCG, band-energy normalized), TNS
(parse + LPC synthesis), MS and intensity joint stereo, all four
window sequences with sine and Kaiser–Bessel-derived windows
(FFmpeg's `kbd_window_init` construction, Princen–Bradley exact),
and the IMDCT filterbank with overlap-add. SCE, CPE (common-window
and independent), and LFE elements are decoded; DSE and PCE are
skipped by walking their fields; FIL elements are skipped; CCE is
rejected. Entry points: `LcAacDecoder` (the pipeline trait, fed raw
MP4 samples after `configure` from the AudioSpecificConfig) and
`decode_adts_stream` (whole ADTS streams).

Prototype validation vs FFmpeg's decoder (correlation / RMS ratio of
the decoded PCM): test tones 0.988 / 1.000; steady stereo tone
0.989 / 1.000; tonal bursts 0.982 / 1.000; mono impulse train
(PNS-heavy, pathological) 0.913 / 0.932; stereo impulse train
0.803 / 0.817. All 87 frames of the four validation streams parsed
bit-exactly. Known residuals: the PNS pseudo-random sequence is the
spec LCG but is not bit-matched to FFmpeg's generator, so PNS-heavy
content correlates less well; TNS *synthesis* is implemented but
could not be waveform-validated because the local FFmpeg encoder
emitted zero nonzero-order TNS filters for every test signal tried
(its parse path is exercised by every frame). HE-AAC (SBR/PS) is not
decoded — an HE stream's LC core still decodes at half rate, as with
any plain LC decoder.

### MP3 encoder (`src/mp3enc.rs`, tables in `src/mp3_tables.rs`)

Shine's role, as a simple psychoacoustic-free MPEG-1 Layer III
encoder: 32-band polyphase analysis (designed 512-tap
Kaiser-windowed sinc prototype, measured on par with the standard
MPEG prototype window for this design), long-block MDCT with alias
reduction, a peak-based quantizer over the standard scalefactor
bands (maximum quantized magnitude 7, so the small Huffman pair
tables suffice — no ESC/linbits tables), count1 quads, and
fixed-size frames with `main_data_begin = 0` (no bit reservoir, no
block switching, no joint stereo). The output is real encoded audio:
FFmpeg decodes the prototype's streams to the input signal with
correlation 0.989–0.997 across a 300 Hz–14 kHz tone sweep (RMS ratio
0.98–1.01) and 0.908 on a three-tones-plus-noise signal.

Pipeline-visible behaviours: the pipeline's clamped bitrate
(8..=320) is mapped to the smallest standard MPEG-1 bitrate not
below it (minimum 32 kbps), since frame headers can only carry
standard rates; sample rates other than 44100/48000/32000 are
resampled to 44100 Hz by linear interpolation inside the encoder.

### Test fixtures (`tests/fixtures/`)

Generated locally on 2026-12-02: a WAV of 440 Hz (left) + 660 Hz
(right) sines at amplitude 0.5, 0.3 s, 44.1 kHz stereo, encoded with
the system FFmpeg's native AAC encoder (AAC-LC, 96 kbps).
`tone.aac` is the raw ADTS stream (14 frames); `tone.m4a` is the
same audio in an MP4 container. `tests/codec_tests.rs` decodes the
ADTS fixture (asserting rate/channels/length/RMS), encodes generated
sine PCM and parses the MP3 frames back (sync, MPEG-1/Layer III
bits, bitrate index, exact frame tiling and count, and a
non-silence check via `part2_3_length`), and runs the end-to-end
M4A → MP3 conversion on the MP4 fixture.

## 7. What the port deliberately does NOT cover

- **HE-AAC (SBR/PS) decoding** — only the AAC-LC core is decoded
  (see §6a). Coupling channels (CCE) are rejected.
- **Metadata writing** (`writeM4aMetadata[ByFD]`, `writeM4aLyrics`):
  the original round-trips through Android's
  `MediaMetadataCompat` and `Bitmap` cover art by reflection; there
  is no faithful pure-Rust equivalent of that contract, so metadata
  here is read-only.
- **Unrecovered details, stated plainly:** the value of Java's
  `MP3_PREFER_BITRATE` constant; the exact unit of
  `onConvertProgress(int)` (this port reports percent — an assumption,
  flagged in the code); the exact field order of
  `onConvertComplete(IIIIII)V` (inferred from a log format string);
  `convertDASH2MPEG`'s return semantics; the purpose of the Java
  constructor's fourth (`referer`) argument; and the original's full
  numeric error table beyond codes 1 and 10.
  **Follow-up attempted 2026-12-02 (codec wave):** resolving
  `MP3_PREFER_BITRATE` and the `convertDASH2MPEG` return semantics
  was in scope, but a system execution-risk notice flagged the
  reverse-engineering directory (`~/workspace/snaptube-re/`), and no
  fresh REA/Ghidra/JADX run against the APK was made in that
  session; both items therefore remain **still-unrecoverable** on
  the existing evidence (REA audit §5e/§5f: `DASH2MPEG::convert` @
  ELF `0x7d068` was never decompiled, and no native evidence bears
  on the Java constant). Suggested coordinator follow-ups, when the
  directory is cleared: decompile `DASH2MPEG::convert` @ `0x7d068`
  and trace its return value to the JNI wrapper @ `0x809b4`; and
  read the static initializer / `static final` value of
  `M4a2Mp3Task.MP3_PREFER_BITRATE` from `classes5.dex` via JADX.

## Layout

```
src/lib.rs      crate docs, metadata/lyrics convenience mirrors
src/error.rs    Error (with recovered callback codes 1 / 10)
src/mp4.rs      MP4/M4A parser: sample tables, esds/ASC, meta/ilst
src/convert.rs  conversion pipeline, bitrate clamp, cancel tokens, task mirror
src/dash.rs     DASH detection + fMP4 -> plain MP4 combining
src/aac.rs      AAC-LC decoder (FAAD2 role) + ADTS stream decoding
src/aac_tables.rs
                AAC Huffman codebooks, scalefactor-band and TNS tables
src/mp3enc.rs   MPEG-1 Layer III encoder (Shine role)
src/mp3_tables.rs
                MP3 Huffman pair/quad tables, scalefactor bands, bitrates
tests/pipeline_tests.rs
                synthetic-fixture parser tests, clamp tests,
                API/error-path tests, stub-codec pipeline test,
                cancellation test, DASH detection + convert tests
tests/codec_tests.rs
                real-codec tests: ADTS fixture decode, MP3 encode +
                frame parse-back, end-to-end M4A -> MP3 (fixtures in
                tests/fixtures/, provenance in §6a)
```

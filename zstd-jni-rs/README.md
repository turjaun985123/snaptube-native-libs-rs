# zstd-jni-rs

A pure-Rust, zero-dependency clean-room port (**subset** — see
[Port subset](#port-subset--exact-statement)) of SnapTube's
**`libzstd-jni-1.5.7-11.so`** — the Zstandard JNI binding: zstd **1.5.7**
with the zstd-jni binding, build **11**, Java package
`com.github.luben.zstd`.

Reverse-engineered statically from the SnapTube APK (ELF census + dex
analysis); nothing from the original binary was executed.
`#![forbid(unsafe_code)]`, no crates.

> **Verification status: UNVERIFIED — awaiting CI.**
> Per the project's write-only rule, this crate was written without any
> local build or test run. The test suite in `tests/codec.rs` is written
> but has **not** been executed locally; it runs in GitHub Actions.
> No test-pass or clippy claim is made here.

## 1. ELF census (arm64-v8a build)

- File: `apk/lib/arm64-v8a/libzstd-jni-1.5.7-11.so`, **603,960 bytes**,
  ELF64 LSB shared object, AArch64, **stripped**, entry 0xfa90.
- SONAME: `libzstd-jni-1.5.7-11.so` (the file name is its own SONAME).
- NEEDED: `libm.so`, `libdl.so`, `libc.so` only — the whole zstd library
  (including legacy v0.4–v0.7 frame support, FSE/Huffman, COVER/dictionary
  training, multithreading) is statically linked in.
- `.dynsym`: 766 entries, 733 defined — the full public `ZSTD_*` /
  `ZDICT_*` / `FSE_*` / `HUF_*` C API is exported alongside the JNI layer.
- **148 JNI exports**, all in one contiguous block 0x63d28–0x6723c,
  covering 14 Java classes (full table in the appendix):
  - `Zstd` — one-shot byte-array / direct-buffer compress & decompress,
    `compressUnsafe`/`decompressUnsafe`, size queries
    (`decompressedSize0`, `getFrameContentSize0`,
    `findFrameCompressedSize0`), dictionary load/get-id helpers,
    dictionary training (`trainFromBuffer0`, `trainFromBufferDirect0`),
    ~25 `setCompression*`/`setDecompression*` parameter setters on a
    shared native context, limit getters (`windowLogMin/Max`,
    `chainLogMin/Max`, `hashLogMin/Max`, `searchLogMin/Max`,
    `magicNumber`, `blockSizeMax`, `default/min/maxCompressionLevel`),
    and 23 `err*` constant accessors returning `ZSTD_ErrorCode` values.
  - `ZstdCompressCtx` (14 natives: init/free, setLevel0, setChecksum0,
    setContentSize0, setDictID0, setPledgedSrcSize0, loadCDict0 /
    loadCDictFast0, reset0, getFrameProgression0, compressByteArray0,
    compressDirectByteBuffer0, compressDirectByteBufferStream0) and
    `ZstdDecompressCtx` (11 natives: init/free, loadDDict0 /
    loadDDictFast0, reset0, four decompress variants).
  - Streaming classes: `ZstdOutputStreamNoFinalizer` (7),
    `ZstdInputStreamNoFinalizer` (6),
    `ZstdDirectBufferCompressingStreamNoFinalizer` (10),
    `ZstdDirectBufferDecompressingStreamNoFinalizer` (5),
    `ZstdBufferDecompressingStreamNoFinalizer` (5).
  - Dictionary holders: `ZstdDictCompress` / `ZstdDictDecompress`
    (init / initDirect / free, 3 each).

## 2. Version evidence

- The literal string `1.5.7` is embedded in the `.so` (the return value
  of `ZSTD_versionString`), and the SONAME / file name is
  `libzstd-jni-1.5.7-11.so`.
- The dex contains `libzstd-jni-1.5.7-11` and the unpack error string
  `Cannot unpack libzstd-jni-1.5.7-11: ` in
  `com.github.luben.zstd.util.Native`.
- Constants decoded from the tiny JNI getter functions themselves
  (two-instruction AArch64 stubs):
  `magicNumber` @ 0x67160 → `0xFD2FB528`; `blockSizeMax` @ 0x6716c →
  131072; `defaultCompressionLevel` @ 0x67174 → 3;
  `windowLogMin` @ 0x6712c → 10; `windowLogMax` @ 0x67134 → 31.
- Error-code values decoded the same way from the `err*` stubs at
  0x67184–0x6723c: NoError 0, Generic 1, PrefixUnknown 10,
  VersionUnsupported 12, FrameParameterUnsupported 14,
  FrameParameterWindowTooLarge 16, CorruptionDetected 20,
  ChecksumWrong 22, DictionaryCorrupted 30, DictionaryWrong 32,
  DictionaryCreationFailed 34, ParameterUnsupported 40,
  ParameterOutOfBound 42, TableLogTooLarge 44, MaxSymbolValueTooLarge 46,
  MaxSymbolValueTooSmall 48, StageWrong 60, InitMissing 62,
  MemoryAllocation 64, WorkSpaceTooSmall 66, DstSizeTooSmall 70,
  SrcSizeWrong 72, DstBufferNull 74. These are exactly the values the
  Rust [`ErrorCode`] enum uses.

## 3. Java API surface recovered from dex (classes2.dex)

39 classes under `com/github/luben/zstd/` ship in this app, including:
`Zstd`, `ZstdCompressCtx`, `ZstdDecompressCtx`, `ZstdDictCompress`,
`ZstdDictDecompress`, `ZstdDictTrainer`, `ZstdInputStream(NoFinalizer)`,
`ZstdOutputStream(NoFinalizer)`,
`ZstdBufferDecompressingStream(NoFinalizer)`,
`ZstdDirectBufferCompressingStream(NoFinalizer)`,
`ZstdDirectBufferDecompressingStream(NoFinalizer)`,
`BaseZstdBufferDecompressingStreamNoFinalizer`, `ZstdException`
(extends `RuntimeException`; `(J)V` / `(J, String)V` constructors,
`getErrorCode()J`), `ZstdIOException` (same shape, extends
`java.io.IOException`), `ZstdFrameProgression`, `EndDirective`,
`SequenceProducer`, buffer pools, and `util.Native` / `util.ZstdVersion`.

Key `Zstd` method descriptors (recovered verbatim):

- `compress([B[BI)J`, `compress([B[BIZ)J`,
  `compress([B[BLcom/github/luben/zstd/ZstdDictCompress;)J`,
  `compress([B[B[BI)J`, `compress([B)[B`, `compress([BI)[B`
- `decompress([B[B)J`, `decompress([B[B[B)J`, `decompress([B)[B`,
  `decompress([BI)[B`, `decompressFrame([B)[B`
- `native compressBound(J)J`, `native compressUnsafe(JJJJIZ)J`,
  `native decompressUnsafe(JJJJ)J`,
  `native decompressedSize0([BIIZ)J`,
  `native findFrameCompressedSize0([BII)J`
- `native trainFromBuffer0([[B[BZI)J`
- ~40 further `native` setters/getters/`err*` accessors matching the
  JNI export table in the appendix.

In the app itself the library is reached through OkHttp's zstd content
encoding (`gzip,deflate,zstd` in classes4.dex) and a direct
`ZstdInputStream` reference; no first-party SnapTube class calls it.

## 4. Port subset — exact statement

**Encoder** (`compress`, `compress_with_options`, `CompressCtx`):
emits spec-valid zstd frames (RFC 8878) using only

- **Raw blocks** for ordinary chunks, and
- **RLE blocks** for chunks consisting of a single repeated byte,

chunked at the 128 KiB block maximum. Frames carry the content size
(single-segment form) by default, or a window descriptor when content
size is disabled; an optional 4-byte XXH64 content checksum and an
optional zero dictionary-id field can be written. The `level`
parameter is accepted and range-checked (`-131072..=22`) for API
compatibility but **does not change the output** — there is no match
finding and no entropy coding, so output is typically slightly larger
than the input for incompressible data. Any conforming zstd decoder
accepts these frames.

**Decoder** (`decompress`, `DecompressCtx`) handles:

- frames of **Raw**, **RLE** and **Compressed** blocks, with or without
  a stored content size, single-segment or window-descriptor headers,
  all dictionary-id field widths (id must be 0),
- **skippable frames** and **concatenated frames**,
- the optional **XXH64 content checksum** (verified; XXH64 is
  implemented in `src/xxh64.rs`).

Compressed blocks are fully decoded in `src/decode.rs`:

- **FSE** (finite-state entropy) table descriptions — normalized-count
  reading and decoding-table construction per RFC 8878 §4.1.1 — and
  FSE bitstream decoding (LSB-first forward table descriptions,
  reverse bitstreams, two interleaved states where the format uses
  them, e.g. FSE-compressed Huffman weights),
- **Huffman** literal decoding: tree descriptions in both forms
  (direct 4-bit weights and FSE-compressed weights), canonical prefix
  codes, 1-stream and 4-stream literal sections, and Treeless blocks
  reusing the previous block's tree,
- **sequence execution**: literals-length / match-length / offset
  code tables in all four modes (predefined distributions,
  RLE, FSE-described, and Repeat from the previous block), repeat
  offsets (including the zero-literals shift and the `rep1 - 1`
  case), window limits, and the per-block regenerated-size limit.

This covers frames produced by a real zstd encoder at default levels
(and, per the fixture suite, levels 1–19, with/without content size
and checksum, small windows, and multi-block frames) byte-exact.

**Not implemented** (reported, never silently mishandled):

- **Dictionaries**: a frame whose header names a non-zero dictionary
  id → `Error::Zstd(DictionaryWrong)`; the dictionary load/train APIs
  (`loadDict*`, `trainFromBuffer*`, `ZstdDictCompress/Decompress`,
  `compressUsingDict`, …) are not ported. Consequently Repeat mode /
  Treeless blocks that would need dictionary-provided tables in the
  first block are rejected as corruption.
- **Streaming** JNI classes (the `*StreamNoFinalizer` family),
  magicless frames, legacy (pre-1.0) frame formats, multithreading,
  and sequence producers are not ported.
- `find_frame_compressed_size` *scans* Compressed blocks without
  decoding them, so it works on arbitrary valid frames.

Also ported as pure helpers: `compress_bound` (the header-macro
formula), `decompressed_size` / `get_frame_content_size`,
`get_dict_id_from_frame`, `parse_frame_header`, and the version/limit
constants listed in §2.

## 5. Tests (written, not run locally)

`tests/codec.rs` covers: round-trips (empty, 1 byte, text, 300 KB
across the block boundary, mixed RLE/literal runs), byte-exact encoder
output for the empty / RLE / Raw frame shapes, decoding of
hand-constructed RFC 8878 frames (window-descriptor Raw frame, RLE
frame, skippable frame, concatenated frames), corruption on a
too-short Compressed block, `PrefixUnknown` / `SrcSizeWrong` /
`ChecksumWrong` paths, checksum + no-content-size context options,
size/dict-id queries, level validation, the binary-verified constants
and error codes, and published XXH64 seed-0 vectors.

For Compressed blocks, the suite embeds **fixtures of real zstd
output** (byte arrays in `tests/codec.rs`, each with its input
reconstructed in its test). Provenance: no `zstd` CLI or Python
`zstandard` module was installed on the analysis host, so the
fixtures were produced by the host's system **libzstd 1.5.5**
shared library (`libzstd.so.1`, driven through `ZSTD_compress2` via
ctypes) at levels 1, 3 and 19, with variations (content checksum
set, content size omitted, window log 12). The frame format is
stable across 1.5.x (RFC 8878). The fixtures cover
Huffman-compressed literals in 1-stream and 4-stream form,
FSE-compressed and direct Huffman weight descriptions,
FSE-described and predefined sequence tables, multi-block frames,
repeat offsets across blocks, and window-descriptor headers; every
fixture must decode byte-exact. (The APK's `.so` was not executed;
it remains static-analysis evidence only.) During development the
decoder design was additionally cross-checked against several
hundred libzstd-produced streams via a throwaway mirror
implementation; the Rust code itself has **not** been run locally.
**Status: UNVERIFIED — awaiting CI.**

## Appendix — all 148 JNI exports (address, size)

```
Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_recommendedDOutSizeNative @ 0000000000063d28 (4 B)
Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_createDStreamNative @ 0000000000063d2c (4 B)
Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_freeDStreamNative @ 0000000000063d30 (8 B)
Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_initDStreamNative @ 0000000000063d38 (140 B)
Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_decompressStreamNative @ 0000000000063dc4 (500 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_recommendedCOutSize @ 0000000000063fd0 (4 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_createCStream @ 0000000000063fd4 (4 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_freeCStream @ 0000000000063fd8 (8 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_initCStream @ 0000000000063fe0 (80 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_initCStreamWithDict @ 0000000000064030 (276 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_initCStreamWithFastDict @ 0000000000064144 (200 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_compressDirectByteBuffer @ 000000000006420c (388 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_endStream @ 0000000000064390 (152 B)
Java_com_github_luben_zstd_ZstdDirectBufferCompressingStreamNoFinalizer_flushStream @ 0000000000064428 (152 B)
Java_com_github_luben_zstd_ZstdDirectBufferDecompressingStreamNoFinalizer_recommendedDOutSizeNative @ 0000000000064598 (4 B)
Java_com_github_luben_zstd_ZstdDirectBufferDecompressingStreamNoFinalizer_createDStreamNative @ 000000000006459c (4 B)
Java_com_github_luben_zstd_ZstdDirectBufferDecompressingStreamNoFinalizer_freeDStreamNative @ 00000000000645a0 (8 B)
Java_com_github_luben_zstd_ZstdDirectBufferDecompressingStreamNoFinalizer_initDStreamNative @ 00000000000645a8 (140 B)
Java_com_github_luben_zstd_ZstdDirectBufferDecompressingStreamNoFinalizer_decompressStreamNative @ 0000000000064634 (388 B)
Java_com_github_luben_zstd_ZstdDictCompress_init @ 00000000000647c4 (180 B)
Java_com_github_luben_zstd_ZstdDictCompress_initDirect @ 0000000000064878 (180 B)
Java_com_github_luben_zstd_ZstdDictCompress_free @ 000000000006492c (44 B)
Java_com_github_luben_zstd_ZstdDictDecompress_init @ 0000000000064958 (172 B)
Java_com_github_luben_zstd_ZstdDictDecompress_initDirect @ 0000000000064a04 (168 B)
Java_com_github_luben_zstd_ZstdDictDecompress_free @ 0000000000064aac (44 B)
Java_com_github_luben_zstd_Zstd_decompressFastDict0 @ 0000000000064ad8 (252 B)
Java_com_github_luben_zstd_Zstd_compressFastDict0 @ 0000000000064bd4 (252 B)
Java_com_github_luben_zstd_Zstd_compressDirectByteBufferFastDict0 @ 0000000000064cd0 (196 B)
Java_com_github_luben_zstd_Zstd_decompressDirectByteBufferFastDict0 @ 0000000000064d94 (196 B)
Java_com_github_luben_zstd_ZstdCompressCtx_init @ 0000000000064e58 (4 B)
Java_com_github_luben_zstd_ZstdCompressCtx_free @ 0000000000064e5c (8 B)
Java_com_github_luben_zstd_ZstdCompressCtx_setLevel0 @ 0000000000064e64 (16 B)
Java_com_github_luben_zstd_ZstdCompressCtx_setChecksum0 @ 0000000000064e74 (20 B)
Java_com_github_luben_zstd_ZstdCompressCtx_setContentSize0 @ 0000000000064e88 (20 B)
Java_com_github_luben_zstd_ZstdCompressCtx_setDictID0 @ 0000000000064e9c (20 B)
Java_com_github_luben_zstd_ZstdCompressCtx_loadCDictFast0 @ 0000000000064eb0 (88 B)
Java_com_github_luben_zstd_ZstdCompressCtx_loadCDict0 @ 0000000000064f08 (148 B)
Java_com_github_luben_zstd_ZstdCompressCtx_reset0 @ 0000000000064f9c (12 B)
Java_com_github_luben_zstd_ZstdCompressCtx_getFrameProgression0 @ 0000000000064fa8 (192 B)
Java_com_github_luben_zstd_ZstdCompressCtx_setPledgedSrcSize0 @ 0000000000065068 (24 B)
Java_com_github_luben_zstd_ZstdCompressCtx_compressDirectByteBufferStream0 @ 0000000000065080 (340 B)
Java_com_github_luben_zstd_ZstdCompressCtx_compressDirectByteBuffer0 @ 00000000000651d4 (240 B)
Java_com_github_luben_zstd_ZstdCompressCtx_compressByteArray0 @ 00000000000652c4 (192 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_init @ 0000000000065384 (4 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_free @ 0000000000065388 (16 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_loadDDictFast0 @ 0000000000065398 (88 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_loadDDict0 @ 00000000000653f0 (148 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_reset0 @ 0000000000065484 (12 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_decompressDirectByteBufferStream0 @ 0000000000065490 (340 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_decompressDirectByteBuffer0 @ 00000000000655e4 (240 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_decompressByteArray0 @ 00000000000656d4 (192 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_decompressByteArrayToDirectByteBuffer0 @ 0000000000065794 (272 B)
Java_com_github_luben_zstd_ZstdDecompressCtx_decompressDirectByteBufferToByteArray0 @ 00000000000658a4 (272 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_recommendedDInSize @ 0000000000065ca8 (4 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_recommendedDOutSize @ 0000000000065cac (4 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_createDStream @ 0000000000065cb0 (4 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_freeDStream @ 0000000000065cb4 (24 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_initDStream @ 0000000000065ccc (128 B)
Java_com_github_luben_zstd_ZstdInputStreamNoFinalizer_decompressStream @ 0000000000065d4c (440 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_recommendedCOutSize @ 0000000000065f10 (4 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_createCStream @ 0000000000065f14 (4 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_freeCStream @ 0000000000065f18 (24 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_resetCStream @ 0000000000065f30 (148 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_compressStream @ 0000000000065fc4 (384 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_endStream @ 0000000000066144 (132 B)
Java_com_github_luben_zstd_ZstdOutputStreamNoFinalizer_flushStream @ 00000000000661c8 (132 B)
Java_com_github_luben_zstd_Zstd_trainFromBuffer0 @ 00000000000662ec (608 B)
Java_com_github_luben_zstd_Zstd_trainFromBufferDirect0 @ 000000000006654c (392 B)
Java_com_github_luben_zstd_Zstd_compressUnsafe @ 0000000000066728 (152 B)
Java_com_github_luben_zstd_Zstd_decompressUnsafe @ 00000000000667c0 (20 B)
Java_com_github_luben_zstd_Zstd_decompressedSize0 @ 00000000000667d4 (68 B)
Java_com_github_luben_zstd_Zstd_getFrameContentSize0 @ 00000000000668a0 (68 B)
Java_com_github_luben_zstd_Zstd_findFrameCompressedSize0 @ 00000000000668e4 (120 B)
Java_com_github_luben_zstd_Zstd_findDirectByteBufferFrameCompressedSize @ 000000000006695c (120 B)
Java_com_github_luben_zstd_Zstd_getDictIdFromFrame @ 00000000000669d4 (72 B)
Java_com_github_luben_zstd_Zstd_getDictIdFromFrameBuffer @ 0000000000066a1c (104 B)
Java_com_github_luben_zstd_Zstd_getDictIdFromDict @ 0000000000066a84 (72 B)
Java_com_github_luben_zstd_Zstd_getDictIdFromDictDirect @ 0000000000066acc (52 B)
Java_com_github_luben_zstd_Zstd_decompressedDirectByteBufferSize @ 0000000000066b00 (108 B)
Java_com_github_luben_zstd_Zstd_getDirectByteBufferFrameContentSize @ 0000000000066b6c (120 B)
Java_com_github_luben_zstd_Zstd_compressBound @ 0000000000066be4 (8 B)
Java_com_github_luben_zstd_Zstd_isError @ 0000000000066bec (32 B)
Java_com_github_luben_zstd_Zstd_getErrorName @ 0000000000066c0c (52 B)
Java_com_github_luben_zstd_Zstd_getErrorCode @ 0000000000066c40 (28 B)
Java_com_github_luben_zstd_Zstd_loadDictDecompress @ 0000000000066c5c (100 B)
Java_com_github_luben_zstd_Zstd_loadFastDictDecompress @ 0000000000066cc0 (72 B)
Java_com_github_luben_zstd_Zstd_loadDictCompress @ 0000000000066d08 (100 B)
Java_com_github_luben_zstd_Zstd_loadFastDictCompress @ 0000000000066d6c (72 B)
Java_com_github_luben_zstd_Zstd_getBuiltinSequenceProducer @ 0000000000066e54 (12 B)
Java_com_github_luben_zstd_Zstd_getStubSequenceProducer @ 0000000000066e60 (12 B)
Java_com_github_luben_zstd_Zstd_registerSequenceProducer @ 0000000000066e6c (16 B)
Java_com_github_luben_zstd_Zstd_setCompressionChecksums @ 0000000000066e7c (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionMagicless @ 0000000000066e98 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionLevel @ 0000000000066eb4 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionLong @ 0000000000066ed0 (112 B)
Java_com_github_luben_zstd_Zstd_setDecompressionLongMax @ 0000000000066f40 (32 B)
Java_com_github_luben_zstd_Zstd_setDecompressionMagicless @ 0000000000066f60 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionWorkers @ 0000000000066f7c (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionJobSize @ 0000000000066f98 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionOverlapLog @ 0000000000066fb4 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionWindowLog @ 0000000000066fd0 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionHashLog @ 0000000000066fec (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionChainLog @ 0000000000067008 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionSearchLog @ 0000000000067024 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionMinMatch @ 0000000000067040 (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionTargetLength @ 000000000006705c (28 B)
Java_com_github_luben_zstd_Zstd_setCompressionStrategy @ 0000000000067078 (28 B)
Java_com_github_luben_zstd_Zstd_setRefMultipleDDicts @ 0000000000067094 (28 B)
Java_com_github_luben_zstd_Zstd_setValidateSequences @ 00000000000670b0 (28 B)
Java_com_github_luben_zstd_Zstd_setSequenceProducerFallback @ 00000000000670cc (40 B)
Java_com_github_luben_zstd_Zstd_setSearchForExternalRepcodes @ 00000000000670f4 (28 B)
Java_com_github_luben_zstd_Zstd_setEnableLongDistanceMatching @ 0000000000067110 (28 B)
Java_com_github_luben_zstd_Zstd_windowLogMin @ 000000000006712c (8 B)
Java_com_github_luben_zstd_Zstd_windowLogMax @ 0000000000067134 (8 B)
Java_com_github_luben_zstd_Zstd_chainLogMin @ 000000000006713c (8 B)
Java_com_github_luben_zstd_Zstd_chainLogMax @ 0000000000067144 (4 B)
Java_com_github_luben_zstd_Zstd_hashLogMin @ 0000000000067148 (8 B)
Java_com_github_luben_zstd_Zstd_hashLogMax @ 0000000000067150 (4 B)
Java_com_github_luben_zstd_Zstd_searchLogMin @ 0000000000067154 (8 B)
Java_com_github_luben_zstd_Zstd_searchLogMax @ 000000000006715c (4 B)
Java_com_github_luben_zstd_Zstd_magicNumber @ 0000000000067160 (12 B)
Java_com_github_luben_zstd_Zstd_blockSizeMax @ 000000000006716c (8 B)
Java_com_github_luben_zstd_Zstd_defaultCompressionLevel @ 0000000000067174 (8 B)
Java_com_github_luben_zstd_Zstd_minCompressionLevel @ 000000000006717c (4 B)
Java_com_github_luben_zstd_Zstd_maxCompressionLevel @ 0000000000067180 (4 B)
Java_com_github_luben_zstd_Zstd_errNoError @ 0000000000067184 (8 B)
Java_com_github_luben_zstd_Zstd_errGeneric @ 000000000006718c (8 B)
Java_com_github_luben_zstd_Zstd_errPrefixUnknown @ 0000000000067194 (8 B)
Java_com_github_luben_zstd_Zstd_errVersionUnsupported @ 000000000006719c (8 B)
Java_com_github_luben_zstd_Zstd_errFrameParameterUnsupported @ 00000000000671a4 (8 B)
Java_com_github_luben_zstd_Zstd_errFrameParameterWindowTooLarge @ 00000000000671ac (8 B)
Java_com_github_luben_zstd_Zstd_errCorruptionDetected @ 00000000000671b4 (8 B)
Java_com_github_luben_zstd_Zstd_errChecksumWrong @ 00000000000671bc (8 B)
Java_com_github_luben_zstd_Zstd_errDictionaryCorrupted @ 00000000000671c4 (8 B)
Java_com_github_luben_zstd_Zstd_errDictionaryWrong @ 00000000000671cc (8 B)
Java_com_github_luben_zstd_Zstd_errDictionaryCreationFailed @ 00000000000671d4 (8 B)
Java_com_github_luben_zstd_Zstd_errParameterUnsupported @ 00000000000671dc (8 B)
Java_com_github_luben_zstd_Zstd_errParameterOutOfBound @ 00000000000671e4 (8 B)
Java_com_github_luben_zstd_Zstd_errTableLogTooLarge @ 00000000000671ec (8 B)
Java_com_github_luben_zstd_Zstd_errMaxSymbolValueTooLarge @ 00000000000671f4 (8 B)
Java_com_github_luben_zstd_Zstd_errMaxSymbolValueTooSmall @ 00000000000671fc (8 B)
Java_com_github_luben_zstd_Zstd_errStageWrong @ 0000000000067204 (8 B)
Java_com_github_luben_zstd_Zstd_errInitMissing @ 000000000006720c (8 B)
Java_com_github_luben_zstd_Zstd_errMemoryAllocation @ 0000000000067214 (8 B)
Java_com_github_luben_zstd_Zstd_errWorkSpaceTooSmall @ 000000000006721c (8 B)
Java_com_github_luben_zstd_Zstd_errDstSizeTooSmall @ 0000000000067224 (8 B)
Java_com_github_luben_zstd_Zstd_errSrcSizeWrong @ 000000000006722c (8 B)
Java_com_github_luben_zstd_Zstd_errDstBufferNull @ 0000000000067234 (8 B)
```

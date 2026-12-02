# SnapTube Native Libraries — Reverse Engineering + Rust Ports

Every native library (`.so`) inside the SnapTube APK (com.snaptube.premium 7.69.1)
has been statically reverse-engineered, and each one has its own individual
Rust crate. One crate per library (grouped only where the libraries form a
single pipeline: the two daemon variants, the four Crashlytics libs, the two
Matrix hook libs; the two Pangle utilities are one crate each).

**Verification status: CI GREEN.** All code was written in write-only mode
under a CI-only rule: no local `cargo build` / `cargo test` / `cargo clippy`
was run during development. Verification is GitHub Actions only —
[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `cargo test` +
`cargo clippy --all-targets` for every crate on push. After two consolidated
fix rounds from the first CI verdict, and a further REA-audit fix round (2026-12-02, see snaptube-re/REA-AUDIT.md), run **46804913244** passed with
**229 tests passed, 0 failed** across all 13 crates (clippy included).

**Completion wave (2026-12-02):** every remaining functional gap that
evidence could close has been closed — real AAC/MP3 codecs in mp3cvt-rs,
full zstd decompression, MMKV AES encryption, 20 recovered nms opcodes,
working daemon/file-lock/crash-capture implementations, complete Yoga
features, and `libvideo-rs` moved into this repo with a WebM input path.
CI: first completion push run **46822905967** failed only in mp3cvt-rs
(one E0308 type error); fix round run **46823063591** passed with
**309 tests passed, 0 failed** across all **14 crates** (clippy included).
The only items left open are the two evidence-documented unknowns
(pglarmor composition, residual nms opcodes) — see the rows and the
"Still open" section below.

**Unknowns wave (2026-12-02):** the open list was attacked head-on.
**pglarmor composition — RESOLVED:** a VM lifter/emulator
(`pglarmor-rs/notes/`) decoded both `bc()` programs; ops 1010/1011 are
two *different* schemes (1010 = TEA-variant CBC assembly, 1011 =
AES-128-CTR, Nr = 6) and both are now implemented with model-vector and
round-trip tests (README §4c; no known plaintext/ciphertext pair exists,
so device-equivalence is stated as unproven). **nms — 5 more opcodes
implemented** (223, 302 via the recovered protobuf-c-style parser
`FUN_0012667c`; 154/156/162 pinned to their exact slot/property/proc
inputs); only 224 remains (see "Still open"). **mp3cvt leftovers —
RESOLVED:** `MP3_PREFER_BITRATE` = 128 (DEX `static_values` of
`M4a2Mp3Task`) and `convertDASH2MPEG` return semantics pinned
(0 = success, −2..−9 = failure stages; Ghidra decompile of
`DASH2MPEG::convert` @0x7d068). **mmkv tombstone — CLOSED, Verdict A:**
the tombstone exists (singular remove appends an empty-value record;
plural remove deletes by full write-back), traced in Ghidra and
implemented (README §3.3). CI for this wave: run **46833789942** — **332 tests passed, 0 failed** across all 14 crates (clippy included).

All crates: pure Rust, `#![forbid(unsafe_code)]`, zero external dependencies.
Each crate's `README.md` is its RE report: vendor/purpose, JNI exports with
addresses, Java/Kotlin calling classes recovered from the dex, what the port
covers, and what it deliberately does not. Anything that could not be
recovered from evidence is stated as such in the README — never guessed.

| # | Library | Size (arm64) | Vendor / purpose | Crate | Port status | Verification |
|---|---------|-------------:|------------------|-------|-------------|--------------|
| 1 | libvideo_v1.so | 576,368 | SnapTube's own — FFmpeg-based video+audio MP4 muxer (`CombinTask.combvideo`) | [libvideo-rs](libvideo-rs/) (moved into this repo 2026-12-02; the standalone folder remains as the original) | **Full** — MP4 remux + new WebM/EBML input (VP9/VP8 + Opus → MP4), same API/error codes | CI GREEN (run 46823063591) |
| 2 | libmp3cvt.so | 699,864 | SnapTube's own — M4A→MP3 converter (FAAD2 decode + Shine encode, **not** LAME/FFmpeg) + M4A metadata/lyrics + DASH→MP4 | [mp3cvt-rs](mp3cvt-rs/) | **Functional** — real pure-Rust AAC-LC decoder + MPEG-1 Layer III encoder wired into convert (end-to-end M4A→MP3 produces playable MP3); HE-AAC SBR/PS not decoded | CI GREEN (run 46833789942) |
| 3 | libfastmd5_v1.so | 6,792 | twmacinta Fast MD5 — native block-transform accelerator for `com.twmacinta.util.MD5` | [fastmd5-rs](fastmd5-rs/) | **Full** (standard RFC 1321, proven from constants/rotations in the binary) | CI GREEN (run 46804913244) |
| 4 | libimagehash.so | 460,872 | com.dywx — DCT pHash + dHash for similar-photo scanning, over libjpeg-turbo | [imagehash-rs](imagehash-rs/) | **Full** (hash computation incl. the original's packing quirks; JNI/JPEG glue out of scope) | CI GREEN (run 46804913244) |
| 5 | libdaemon_api20.so | 10,616 | SnapTube ads keeper — MarsDaemon API<21 variant: fork/exec `mars_d` child watched over pipes | [daemon-rs](daemon-rs/) | API-level model + real api21 lifecycle (see row 6) | CI GREEN (run 46823063591) |
| 6 | libdaemon_api21.so | 9,928 | SnapTube ads keeper — MarsDaemon API≥21 variant: mutual flock + indicator-file handshake + inotify | [daemon-rs](daemon-rs/) | **Functional** — real lifecycle via `std::process::Command` + lock file + indicator-file handshake (polling instead of inotify, documented); kill only as documented opt-in | CI GREEN (run 46823063591) |
| 7 | libbuffer_pgl.so | 9,000 | ByteDance Pangle / GeckoX — mmap- and memory-backed file buffers (**no Java caller in this APK** — inert cargo) | [buffer-pgl-rs](buffer-pgl-rs/) | Functional-equivalent (mmap modelled with write-back-on-flush; gap documented) | CI GREEN (run 46804913244) |
| 8 | libfile_lock_pgl.so | 6,312 | ByteDance Pangle / GeckoX — POSIX **fcntl** record locks (proven not flock) for `geckox.utils.FileLock` | [file-lock-pgl-rs](file-lock-pgl-rs/) | **Functional** — faithful in-process fcntl byte-range model + inter-process whole-file locks via std `File::lock` (mapping/limits documented; byte-range inter-process stays model-only) | CI GREEN (run 46823063591) |
| 9 | libpglarmor.so | 68,776 | ByteDance Pangle — "cypher 4" payload encryption core (`PglCryptUtils.bc`: 1010 encrypt / 1011 decrypt) | [pglarmor-rs](pglarmor-rs/) | **Functional** — composition **recovered by VM lifting** (unknowns wave, README §4c): 1010 and 1011 are two different schemes, not inverses — 1010 assembles a padded block and runs the TEA-variant core @0x3720, 1011 unpacks a key-block by pure byte permutation and runs AES-128-CTR (Nr = 6) @0xF680; both implemented with round-trip + model-vector tests; no known pair exists, so device-equivalence is stated as unproven | CI GREEN (run 46833789942) |
| 10 | libnms.so | 302,248 | ByteDance Pangle SSDK (`com.pgl.ssdk`) — device-signal/security collector behind `PglSSManager` (identified from evidence; acronym expansion not recovered) | [nms-rs](nms-rs/) | **Functional (partial)** — **25 opcodes implemented** in `RecoveredBackend`: unknowns wave decompiled the parser `FUN_0012667c` (protobuf-c-style) resolving 223/302, and pinned the bitmask collectors 154/156/162 to their exact slot/property/`/proc` inputs; only opcode 224 remains unimplemented — its composition is now fully lifted (wyhash-variant feature hash → nested-VM TEA-family encryption → base64 String) but a faithful port is blocked on the untranscribed cipher rounds inside the nested program plus two runtime inputs (Java `njss` callback result, syscall-402 device buffer) that do not exist statically (README residue row) | CI GREEN (run 46833789942) |
| 11 | libmmkv.so | 597,000 | Tencent MMKV v1.3.14 — mmap key-value store (append log + CRC + MiniPB varint) | [mmkv-rs](mmkv-rs/) | **Functional** — format core + **AES-128-CFB encryption** (mode pinned from the binary's crypter: raw key truncated/zero-padded to 16 B, no KDF; IV in meta @12..28) with cryptKey/reKey; **tombstone encoding binary-evidenced and implemented** (unknowns wave: singular remove appends an empty-value tombstone via `FUN_00150460`/`appendDataWithKey`; plural remove = full write-back; load erases zero-length values — README §3.3) | CI GREEN (run 46833789942) |
| 12 | libzstd-jni-1.5.7-11.so | 603,960 | luben zstd-jni — Zstandard 1.5.7 JNI binding (148 JNI exports catalogued) | [zstd-jni-rs](zstd-jni-rs/) | **Functional** — full decompression incl. FSE + Huffman literals + sequence execution (real-zstd fixtures round-trip byte-exact); compression stays Raw/RLE; dictionaries/streaming out of scope | CI GREEN (run 46823063591) |
| 13 | libcrashlytics.so | 195,568 | Firebase Crashlytics 3.2.0 — in-process JNI client (`external_api_*`) | [crashlytics-rs](crashlytics-rs/) | **Functional** (one crate for all four libs: report DB model, minidump container, session state + **panic-hook crash capture** writing recovered-style artifacts + handler CLI; signal/ptrace capture is the documented platform boundary — needs unsafe, deliberately not done) | CI GREEN (run 46823063591) |
| 14 | libcrashlytics-common.so | 755,864 | Google Crashpad (vendored) — handler server, minidump writer, upload | [crashlytics-rs](crashlytics-rs/) | API-level (same crate) | CI GREEN (run 46804913244) |
| 15 | libcrashlytics-handler.so | 185,960 | Firebase Crashlytics — CrashpadMain JNI shim for the handler process | [crashlytics-rs](crashlytics-rs/) | API-level (same crate) | CI GREEN (run 46804913244) |
| 16 | libcrashlytics-trampoline.so | 9,584 | Firebase Crashlytics — not a library: a PIE executable that dlopens the handler and tail-calls `CrashpadHandlerMain` | [crashlytics-rs](crashlytics-rs/) | API-level (same crate; trampoline modelled as a plan function) | CI GREEN (run 46804913244) |
| 17 | libtt_ugen_layout.so | 440,672 | ByteDance UGen — actually **Facebook Yoga 3.x** vendored; layout driven from Java via dynamically-registered JNI | [tt-ugen-layout-rs](tt-ugen-layout-rs/) | **Functional** — layout core + flex-wrap/align-content/wrap-reverse, baseline alignment, measure callbacks (former non-goals, now implemented with tests) | CI GREEN (run 46823063591) |
| 18 | libmatrix-hookcommon.so | 173,912 (v7a only) | Tencent Matrix — iQIYI **xHook 1.1.12** PLT-hook engine + Matrix SO-load monitor | [matrix-hook-rs](matrix-hook-rs/) | API-level (hook registry/lifecycle model; all patching out of scope by design) | CI GREEN (run 46804913244) |
| 19 | libmatrix-pthreadhook.so | 13,912 (v7a only) | Tencent Matrix — pthread_create hook that halves thread stack sizes (decision chain recovered) | [matrix-hook-rs](matrix-hook-rs/) | API-level (same crate; `shrink_decision()` as a pure function) | CI GREEN (run 46804913244) |

## Notes

- Static analysis only — no `.so` or APK code was ever executed during the RE.
- The armeabi-v7a copies were censused for every library; the two Matrix libs
  exist only in v7a. `libvideo_v1_v7a.so` in the v7a folder is not a library —
  it is a 15-byte text marker.
- Test counts per crate are in each crate's README; totals across the repo:
  14 crates, 332 CI-verified tests.

## Still open (evidence-documented unknowns only)

- **nms opcode 224** — the last unimplemented opcode. The unknowns wave
  lifted its VM program end-to-end (same VM family as pglarmor; the
  pglarmor lifter adapted directly): 224 computes a feature hash —
  integrity bitmask + wyhash-variant keyed hash over a String and a
  byte[] — assembles an 81-byte work buffer, then a nested VM program
  PKCS#7-pads it to 96 bytes, encrypts it with a TEA-family cipher
  (`FUN_0012a380`, 256-bit selected), base64-encodes it and returns it
  as a String. A faithful port is blocked on: (1) the cipher rounds and
  key-buffer construction inside the nested program are identified but
  not yet transcribed instruction-by-instruction; (2) two inputs do not
  exist statically — the Java-side `njss(0, null)` callback result and
  the syscall-402 device-state buffer — so even a transcribed cipher
  could not reproduce device outputs from this APK alone. An approximate
  port would emit wrong hashes, so 224 stays unimplemented, with the
  full evidence chain in the crate README and `nms-rs/notes/`.
- **pglarmor validation limit (caveat, not an unknown)** — both `bc()`
  schemes are implemented and validated against an independent Python
  model of the lifted bytecode (round trips, FIPS-197 anchor), but no
  real plaintext/ciphertext pair from a device exists in this
  environment, so byte-equivalence with the shipped binary on-device is
  stated as unproven in README §4c.6.

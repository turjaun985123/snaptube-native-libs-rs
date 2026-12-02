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
**229 tests passed, 0 failed** across all 13 crates (clippy included). The
one exception to this repo's process is `libvideo_v1.so`, whose port lives
outside this repo and was completed and verified earlier (see its row).

All crates: pure Rust, `#![forbid(unsafe_code)]`, zero external dependencies.
Each crate's `README.md` is its RE report: vendor/purpose, JNI exports with
addresses, Java/Kotlin calling classes recovered from the dex, what the port
covers, and what it deliberately does not. Anything that could not be
recovered from evidence is stated as such in the README — never guessed.

| # | Library | Size (arm64) | Vendor / purpose | Crate | Port status | Verification |
|---|---------|-------------:|------------------|-------|-------------|--------------|
| 1 | libvideo_v1.so | 576,368 | SnapTube's own — FFmpeg-based video+audio MP4 muxer (`CombinTask.combvideo`) | [libvideo-rs](../libvideo-rs) (external, pre-existing) | **Full** | Verified earlier (outside this repo's CI-only wave) |
| 2 | libmp3cvt.so | 699,864 | SnapTube's own — M4A→MP3 converter (FAAD2 decode + Shine encode, **not** LAME/FFmpeg) + M4A metadata/lyrics + DASH→MP4 | [mp3cvt-rs](mp3cvt-rs/) | API-level (pipeline + MP4 parsing; codec cores are explicit trait boundaries) | CI GREEN (run 46804913244) |
| 3 | libfastmd5_v1.so | 6,792 | twmacinta Fast MD5 — native block-transform accelerator for `com.twmacinta.util.MD5` | [fastmd5-rs](fastmd5-rs/) | **Full** (standard RFC 1321, proven from constants/rotations in the binary) | CI GREEN (run 46804913244) |
| 4 | libimagehash.so | 460,872 | com.dywx — DCT pHash + dHash for similar-photo scanning, over libjpeg-turbo | [imagehash-rs](imagehash-rs/) | **Full** (hash computation incl. the original's packing quirks; JNI/JPEG glue out of scope) | CI GREEN (run 46804913244) |
| 5 | libdaemon_api20.so | 10,616 | SnapTube ads keeper — MarsDaemon API<21 variant: fork/exec `mars_d` child watched over pipes | [daemon-rs](daemon-rs/) | API-level (safe model; no fork/exec/kill performed) | CI GREEN (run 46804913244) |
| 6 | libdaemon_api21.so | 9,928 | SnapTube ads keeper — MarsDaemon API≥21 variant: mutual flock + indicator-file handshake + inotify | [daemon-rs](daemon-rs/) | API-level (same crate, both variants) | CI GREEN (run 46804913244) |
| 7 | libbuffer_pgl.so | 9,000 | ByteDance Pangle / GeckoX — mmap- and memory-backed file buffers (**no Java caller in this APK** — inert cargo) | [buffer-pgl-rs](buffer-pgl-rs/) | Functional-equivalent (mmap modelled with write-back-on-flush; gap documented) | CI GREEN (run 46804913244) |
| 8 | libfile_lock_pgl.so | 6,312 | ByteDance Pangle / GeckoX — POSIX **fcntl** record locks (proven not flock) for `geckox.utils.FileLock` | [file-lock-pgl-rs](file-lock-pgl-rs/) | API-level (faithful in-process lock model; no inter-process exclusion — documented) | CI GREEN (run 46804913244) |
| 9 | libpglarmor.so | 68,776 | ByteDance Pangle — "cypher 4" payload encryption core (`PglCryptUtils.bc`: 1010 encrypt / 1011 decrypt) | [pglarmor-rs](pglarmor-rs/) | API-level (dispatch + constants + XOR codec recovered; core transform unrecovered — explicitly unsupported, never faked) | CI GREEN (run 46804913244) |
| 10 | libnms.so | 302,248 | ByteDance Pangle SSDK (`com.pgl.ssdk`) — device-signal/security collector behind `PglSSManager` (identified from evidence; acronym expansion not recovered) | [nms-rs](nms-rs/) | API-level (opcode tables, config, manager state machine; per-opcode native bodies unrecoverable — control-flow flattening + encrypted strings) | CI GREEN (run 46804913244) |
| 11 | libmmkv.so | 597,000 | Tencent MMKV v1.3.14 — mmap key-value store (append log + CRC + MiniPB varint) | [mmkv-rs](mmkv-rs/) | Functional-equivalent (on-disk format core + get/set API; AES present in the binary but not ported — encrypted stores rejected explicitly; no mmap/multi-process) | CI GREEN (run 46804913244) |
| 12 | libzstd-jni-1.5.7-11.so | 603,960 | luben zstd-jni — Zstandard 1.5.7 JNI binding (148 JNI exports catalogued) | [zstd-jni-rs](zstd-jni-rs/) | Functional-equivalent (spec-valid frames: Raw/RLE blocks both directions, XXH64 in-crate; FSE/Huffman blocks return Unsupported) | CI GREEN (run 46804913244) |
| 13 | libcrashlytics.so | 195,568 | Firebase Crashlytics 3.2.0 — in-process JNI client (`external_api_*`) | [crashlytics-rs](crashlytics-rs/) | API-level (one crate for all four libs: report DB model, minidump container, session state; signal/ptrace capture documented, not implemented) | CI GREEN (run 46804913244) |
| 14 | libcrashlytics-common.so | 755,864 | Google Crashpad (vendored) — handler server, minidump writer, upload | [crashlytics-rs](crashlytics-rs/) | API-level (same crate) | CI GREEN (run 46804913244) |
| 15 | libcrashlytics-handler.so | 185,960 | Firebase Crashlytics — CrashpadMain JNI shim for the handler process | [crashlytics-rs](crashlytics-rs/) | API-level (same crate) | CI GREEN (run 46804913244) |
| 16 | libcrashlytics-trampoline.so | 9,584 | Firebase Crashlytics — not a library: a PIE executable that dlopens the handler and tail-calls `CrashpadHandlerMain` | [crashlytics-rs](crashlytics-rs/) | API-level (same crate; trampoline modelled as a plan function) | CI GREEN (run 46804913244) |
| 17 | libtt_ugen_layout.so | 440,672 | ByteDance UGen — actually **Facebook Yoga 3.x** vendored; layout driven from Java via dynamically-registered JNI | [tt-ugen-layout-rs](tt-ugen-layout-rs/) | Functional-equivalent (layout core: flex, sizing, positioning; no wrap/baseline/measure callbacks — listed in README) | CI GREEN (run 46804913244) |
| 18 | libmatrix-hookcommon.so | 173,912 (v7a only) | Tencent Matrix — iQIYI **xHook 1.1.12** PLT-hook engine + Matrix SO-load monitor | [matrix-hook-rs](matrix-hook-rs/) | API-level (hook registry/lifecycle model; all patching out of scope by design) | CI GREEN (run 46804913244) |
| 19 | libmatrix-pthreadhook.so | 13,912 (v7a only) | Tencent Matrix — pthread_create hook that halves thread stack sizes (decision chain recovered) | [matrix-hook-rs](matrix-hook-rs/) | API-level (same crate; `shrink_decision()` as a pure function) | CI GREEN (run 46804913244) |

## Notes

- Static analysis only — no `.so` or APK code was ever executed during the RE.
- The armeabi-v7a copies were censused for every library; the two Matrix libs
  exist only in v7a. `libvideo_v1_v7a.so` in the v7a folder is not a library —
  it is a 15-byte text marker.
- Test counts per crate are in each crate's README; totals across the repo:
  13 crates, ~15,000 lines of Rust (source + tests).

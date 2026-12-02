# libvideo-rs

A pure-Rust, zero-dependency port of SnapTube's **`libvideo_v1.so`** — the
tiny native library whose single JNI function
(`com.snaptube.taskManager.CombinTask.combvideo`) merges a separately
downloaded video file + audio file into one MP4 **without an FFmpeg
binary**, by stream-copy remuxing.

Reverse-engineered from the SnapTube 7.69.1 APK (com.snaptube.premium) (full report:
`../snaptube-re/libvideo-REPORT.md`) and reimplemented from the recovered
algorithm — no FFmpeg code, no `unsafe` (`#![forbid(unsafe_code)]`), no
crates.

> **Canonical home:** this copy, inside the `snaptube-libs` repo, is the
> canonical `libvideo-rs` from 2026-12-02 on. The original standalone
> folder (`~/workspace/libvideo-rs`) is kept untouched as the historical
> pre-move copy; all further work (including the WebM input path below)
> happens here.

## What the original does (and this does identically)

1. Opens the **video** input first, then the **audio** input
   (`avformat_open_input` + `avformat_find_stream_info`)
2. Creates the output context, format guessed from the output file name
3. Takes the **first video stream** + **first audio stream** only,
   copies their codec configuration verbatim (`stsd` here, codec context
   there), zeroes `codec_tag`, sets the global-header flag when required
4. Interleave loop: `av_compare_ts` picks whichever packet is earlier,
   timestamps are rescaled (`av_rescale_q_rnd` with the exact `0x2005`
   rounding flags found in the binary; `av_rescale_q` for durations),
   packets written with `av_interleaved_write_frame`; missing timestamps
   are synthesised — here, MP4 sample tables always carry timestamps, so
   this only matters for malformed inputs, which are rejected instead
5. Every **100 video packets**, the Java `onProgress(current, total)`
   callback fires (`total` = duration × fps estimate)
6. Trailer (`moov`) is written last; result code returned

## API — same shapes as the original

```rust
// one-shot, returns the original's int code (0 = success)
let code = libvideo::combvideo(audio_path, video_path, output_path);

// the CombinTask mirror, with its listener interface (a(I)V / b(II)V)
let mut task = libvideo::CombinTask::new(audio, video, output);
task.set_listener(Box::new(my_listener)); // on_done(code), on_progress(cur, total)
let code = task.run();                    // -1 on unexpected panic, like the Java catch

// typed Rust API
libvideo::combine(audio, video, output, &mut progress)?; // Result<(), libvideo::Error>

// diagnostics
let info = libvideo::probe(path)?;        // tracks + full sample tables
```

## Result codes — byte-for-byte the original's

The Java constants are the **signed values themselves** — identical to the
native returns (verified by JADX's DEX static-value decoding; an earlier
unsigned reading came from androguard's `get_init_value()` not
sign-extending the DEX encoded values).

| native / Java (signed) | meaning |
|-------:|---------|
| 0 | `COMB_SUCCESS` |
| -1 | `COMB_NATIVE_CRASH` (panic/exception path) |
| -2 | `AUDIO_INPUTFILE_OPEN_ERROR` |
| -3 | `VIDEO_INPUTFILE_OPEN_ERROR` |
| -4 | `AUDIO_INPUT_FORMAT_ERROR` |
| -5 | `VIDEO_INPUT_FORMAT_ERROR` |
| -6 | `ALLOC_CONTEXT_ERROR` |
| -7 | `ALLOC_STREAM_ERROR` |
| -8 | `COPY_CONTEXT_ERROR` |
| -9 | `CREATE_FILE_ERROR` |
| -10 | `WRITE_HEADER_ERROR` |
| -11 | `WRITE_PACKET_ERROR` |
| -12 | `WRITE_TRAILER_ERROR` |

(`Error::byte_code()` still exposes the two's-complement byte of a code,
`code & 0xFF` — a byte representation, not the Java constant value.)

**One deliberate fix:** in the original binary `-11` is *dead* — a
packet-write failure falls through to the trailer and is masked (it can
even return 0). This port returns `-11` properly. Everything else,
including the progress protocol and first-stream-only rule, matches.

## Scope

Inputs: MP4-family files — a video-only `.mp4` (e.g. `avc1`) and an
audio-only `.m4a` (e.g. `mp4a`/AAC), which is exactly what `CombinTask`
is fed in the app — **and WebM files** (next section). Either input may
use either container, chosen by magic bytes, not file name. Output:
MP4 (`moov` at the end, like the original's movenc default). Fragmented
MP4 is rejected. Inputs are read into memory for parsing; sample data
is copied through, never decoded or re-encoded.

## WebM input (added 2026-12-02, in this repo copy)

`src/webm.rs` is a small EBML reader (varint ids/sizes, `Segment`,
`Info`, `Tracks`, `Cluster`, `Timestamp`/`TimestampScale`,
`SimpleBlock`/`BlockGroup` incl. Xiph/fixed/EBML lacing) that builds
the same internal track/sample model as the MP4 parser, so WebM inputs
flow through the **unchanged** interleave loop, MP4 writer, `combvideo`
API, error codes and progress protocol (callbacks every 100 video
packets, exactly as for MP4 inputs).

* **Selection:** first **VP9** video track (else first **VP8**), first
  **Opus** audio track. A WebM carrying both tracks may be passed as
  both the audio and the video argument.
* **Timestamps:** block timecodes are normalised from
  `(cluster Timestamp + block timecode) × TimestampScale` to a
  90 000 Hz video / 48 000 Hz audio timescale. Durations come from
  `BlockDuration`, else the next sample's timestamp, else the track's
  `DefaultDuration`, else a codec-typical fallback.
* **Synthesised `stsd`:** VP9 → `vp09` + minimal valid `vpcC` (profile /
  level / bit depth / chroma / colour fields taken from the VP9
  `CodecPrivate` when present, sane BT.709 defaults otherwise);
  VP8 → `vp08` — **non-standard in MP4** (no ISO registration; a bare
  visual sample entry, as FFmpeg's mov muxer emits — strict MP4 players
  may refuse it); Opus → `Opus` + `dOps` built from the WebM
  `CodecPrivate` (`OpusHead`: channels, pre-skip, input rate, gain).
* **Rejected with the original's format codes:** Vorbis (`A_VORBIS`)
  and any other non-VP9/VP8 video or non-Opus audio codec → `-4`
  (audio) / `-5` (video) with the codec named in the message; truncated
  or malformed EBML → the same format codes. Nothing is transcoded —
  an unsupported codec is an error, never a silent re-encode.
* **Tests:** `tests/webm.rs` remuxes committed FFmpeg-generated
  fixtures (`tests/fixtures/`, provenance in its README) — VP9+Opus and
  VP8+Opus return 0 and re-probe as MP4 with `vp09`/`vp08` + `Opus`
  tracks, every sample byte-identical to the WebM input; Vorbis and
  truncated fixtures return the codes above.

## Verification

- Unit tests for the timestamp math (`av_rescale_q_rnd`/`av_compare_ts`)
- Integration tests with synthetic MP4 fixtures: output re-parsed and
  every sample compared byte-for-byte; error-code tests; progress
  protocol test (250 frames → callbacks at 100/200 with total 250)
- WebM integration tests (`tests/webm.rs`) with real FFmpeg-generated
  WebM fixtures, verified the same way (see the WebM section above)
- Real-file test: `testsrc` H.264 video + sine AAC audio generated with
  FFmpeg, combined with this library, `ffprobe` validates both streams
  and a full FFmpeg decode of the output passes

```sh
cargo test
cargo run --release --example combine -- audio.m4a video.mp4 out.mp4
```

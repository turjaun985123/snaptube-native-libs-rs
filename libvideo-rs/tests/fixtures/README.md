# WebM test fixtures

Real WebM files generated once with FFmpeg 8.1.2 (`/usr/bin/ffmpeg`,
fixture generation only — no crate code is built by it) from lavfi
synthetic sources, and committed so CI needs no FFmpeg:

```sh
# vp9_opus.webm — 1 s, 320x240 @ 25 fps VP9 (Profile 0, yuv420p) + Opus
ffmpeg -f lavfi -i testsrc=duration=1:size=320x240:rate=25 \
       -f lavfi -i sine=frequency=440:duration=1 \
       -vf format=yuv420p -c:v libvpx-vp9 -b:v 200k -c:a libopus \
       -shortest vp9_opus.webm
# → ffprobe -count_packets: 25 VP9 packets, 51 Opus packets

# vp8_opus.webm — same sources, VP8 (libvpx) + Opus
ffmpeg -f lavfi -i testsrc=duration=1:size=320x240:rate=25 \
       -f lavfi -i sine=frequency=440:duration=1 \
       -vf format=yuv420p -c:v libvpx -b:v 200k -c:a libopus \
       -shortest vp8_opus.webm
# → ffprobe -count_packets: 25 VP8 packets, 51 Opus packets

# vorbis.webm — 0.5 s audio-only Vorbis (the negative fixture)
ffmpeg -f lavfi -i sine=frequency=440:duration=0.5 -c:a libvorbis vorbis.webm
```

Properties the tests rely on (verified at generation time): EBML
`TimestampScale` 1 000 000 ns, no block lacing, video track carries
`DefaultDuration` 40 000 000 ns, the Opus track's `CodecPrivate` is a
19-byte `OpusHead` (1 channel, pre-skip 312, 48 000 Hz).

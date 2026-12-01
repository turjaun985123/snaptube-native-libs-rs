# buffer-pgl-rs

A pure-Rust, zero-dependency port of ByteDance Pangle's
**`libbuffer_pgl.so`** — the tiny GeckoX native buffer library shipped
in the SnapTube APK — reverse-engineered statically (readelf census +
Capstone disassembly of every exported function) and reimplemented
from the recovered behaviour. No `unsafe` (`#![forbid(unsafe_code)]`),
no crates.

**Verification status: UNVERIFIED — awaiting CI.** Per the project's
standing rule, nothing in this crate was compiled or tested locally;
the test suite under `tests/` was written but not run. GitHub Actions
is the source of truth for build/test/clippy verdicts.

## 1. ELF census (arm64, `lib/arm64-v8a/libbuffer_pgl.so`)

- 9,000 bytes, ELF64 AArch64, stripped, BuildID
  `197328c3ea598c2ec416d0424a6cb9a542d4ee21`, SONAME
  `libbuffer_pgl.so`, built with Android clang 11.0.5 / LLD 11.0.5.
- NEEDED: `liblog.so`, `libm.so`, `libdl.so`, `libc.so` (the libm/libdl
  entries are unused boilerplate — no math/dl imports).
- 30 dynsyms: 17 imports, 12 defined JNI/C++ exports, no `JNI_OnLoad`
  (plain static JNI name binding).
- Imports: `open lseek close ftruncate mmap mremap msync munmap
  calloc free write __read_chk strerror __errno
  __android_log_print __cxa_finalize __cxa_atexit`.

### Exports (all of them)

| address | size | symbol |
|---:|---:|---|
| 0x1028 | 440 | `Java_..._impl_MMapBuffer_nCreate` |
| 0x11e0 | 32 | `Java_..._impl_MMapBuffer_nWrite` |
| 0x1200 | 12 | `Java_..._impl_MMapBuffer_nRelease` |
| 0x120c | 32 | `Java_..._impl_MMapBuffer_nRead` |
| 0x122c | 132 | `Java_..._impl_MMapBuffer_nFlush` |
| 0x12b0 | 736 | `Java_..._impl_MemoryBuffer_nCreate` |
| 0x1590 | 132 | `_Z8readFulliPal` (`readFull(int, char*, long)`) |
| 0x1614 | 32 | `Java_..._impl_MemoryBuffer_nWrite` |
| 0x1634 | 32 | `Java_..._impl_MemoryBuffer_nRead` |
| 0x1654 | 8 | `Java_..._impl_MemoryBuffer_nRelease` |
| 0x165c | 304 | `Java_..._impl_MemoryBuffer_nFlush` |
| 0x178c | 136 | `Java_..._impl_MReMapBuffer_nMReMap` |

(`...` = `com_bykv_vk_openvk_preload_geckox_buffer`.)

## 2. Recovered behaviour

All errors are thrown as `java/io/IOException` — with `strerror(errno)`
or one of the fixed `.rodata` strings quoted below. JNI signatures are
reconstructed from the register usage in the disassembly (the shipped
dex contains no class with these names — see §3).

### MMapBuffer

```c
jlong nCreate(JNIEnv*, jobject, jstring path, jlong length) {
    const char *p = GetStringUTFChars(path);
    int fd = open(p, O_RDWR|O_CREAT|O_CLOEXEC /*0x80042*/, 0666);
    ReleaseStringUTFChars(path, p);
    if (fd < 0) throw IOException(strerror(errno)), return 0;
    off_t len = lseek(fd, 0, SEEK_END);
    if (len == -1) { close(fd); throw IOException(strerror(errno)); return 0; }
    if (len >= 1 && len != length) {           // empty file is fine
        close(fd); throw IOException("inconsistent file length"); return 0;
    }
    if (ftruncate(fd, length)) { close(fd); throw IOException(strerror(errno)); return 0; }
    void *m = mmap(NULL, length, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) {
        log("Buffer", "mmap failed, %s", p);   // NB: p already released
        throw IOException("map failed"); return 0;
    }
    return (jlong)m;
}
// nWrite(env, thiz, jlong addr, jlong off, jbyteArray a, jint aOff, jint len)
//   -> tail-call SetByteArrayRegion(env, a, aOff, len, (void*)(addr+off))
// nRead(...)  -> tail-call GetByteArrayRegion(env, a, aOff, len, (void*)(addr+off))
// nRelease(env, thiz, jlong addr, jlong len) -> tail-call munmap(addr, len)
// jint nFlush(env, thiz, jlong addr, jlong len) {
//     int r = msync(addr, len, MS_SYNC);
//     if (r) throw IOException(strerror(errno));
//     return r;
// }
```

### MemoryBuffer

```c
jlong nCreate(JNIEnv*, jobject, jstring path, jlong length) {
    if (length < 0) throw IOException("length illegal");   // before open!
    int fd = open(path_chars, 0x80042, 0666);              // as above
    if (fd < 0) throw IOException(strerror(errno)), return 0;
    off_t fileLen = lseek(fd, 0, SEEK_END);
    if (fileLen == -1) { close(fd); throw IOException(strerror(errno)); return 0; }
    if (fileLen >= 1 && fileLen != length) {
        close(fd); throw IOException("File lengths are inconsistent"); return 0;
    }
    if (ftruncate(fd, length)) { close(fd); throw IOException(strerror(errno)); return 0; }
    if (lseek(fd, 0, SEEK_SET) != 0) { close(fd); throw IOException("seek failed"); return 0; }
    char *buf = calloc(1, length);
    if (!buf) { close(fd); throw IOException("native calloc failed"); return 0; }
    if (fileLen > 0 && readFull-loop reads != fileLen) {   // __read_chk, EINTR-retried
        free(buf); close(fd); throw IOException("read full failed"); return 0;
    }
    if (close(fd) == -1) { free(buf); throw IOException("close failed"); return 0; }
    return (jlong)buf;
}
// nRead / nWrite: identical 32-byte JNI region tail-calls as MMapBuffer.
// nRelease(env, thiz, jlong addr) -> tail-call free(addr)
// void nFlush(JNIEnv*, jobject, jlong addr, jstring path, jlong len) {
//     int fd = open(path_chars, O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC /*0x80241*/, 0666);
//     if (fd < 0) throw IOException(strerror(errno));
//     ssize_t w = write(fd, addr, len);        // SINGLE write, not looped
//     int c = close(fd);
//     if (w != len) throw IOException(strerror(errno));
//     if (c == -1)  throw IOException("close file failed");
// }
```

### Helpers

```c
// _Z8readFulliPal @ 0x1590 — readFull(fd, buf, count) -> bytes read;
// loops __read_chk, retries on EINTR, stops short only at EOF/error.
// MReMapBuffer.nMReMap(env, thiz, jlong addr, jlong oldLen, jlong newLen):
//     void *m = mremap(addr, oldLen, newLen, MREMAP_MAYMOVE);
//     if (m == MAP_FAILED) { log("Buffer","mremap failed");
//                            throw IOException("mremap failed"); return 0; }
//     return (jlong)m;      // NB: no ftruncate — file size follows at msync
```

Quirks worth knowing: (1) both `nCreate`s accept an *empty* existing
file for any length but reject a non-empty file of any other length;
(2) `MemoryBuffer.nCreate`'s negative-length check fires before the
file is opened; (3) `MemoryBuffer.nFlush` trusts a single `write(2)`
to move the whole buffer; (4) the mmap-failure log line prints the
path *after* `ReleaseStringUTFChars` (use-after-release, log only).

## 3. Java caller verdict

**No Java caller for this library exists in the shipped APK.** The
JNI names point at `com.bykv.vk.openvk.preload.geckox.buffer.impl.
{MMapBuffer, MemoryBuffer, MReMapBuffer}`, but searches run:

- androguard census of every `com/bykv/.../geckox/**` class in all
  six dexes (`classes.dex`–`classes6.dex`): the buffer classes
  present are R8-obfuscated (`buffer/a` abstract, `buffer/a/b` —
  `RandomAccessFile`-backed, `buffer/a/c` — holds two `long` fields
  but declares **no native methods**), plus `buffer/stream/*`.
- exact-string grep of all six dex string pools for `nCreate`,
  `nRead`, `nWrite`, `nFlush`, `nMReMap`, `MMapBuffer`,
  `MemoryBuffer`, `geckox/buffer/impl`, and `buffer_pgl`: **zero
  hits** (the only buffer-adjacent native name present is FileLock's
  `nRelease`, and the only `_pgl` load string is `file_lock_pgl`).

So in this APK the library is inert cargo of the Pangle/GeckoX SDK:
its classes were obfuscated/merged into the pure-Java
implementations, and nothing calls `System.loadLibrary("buffer_pgl")`
or declares its natives. (The unobfuscated GeckoX upstream does
contain these classes; they are not in this APK.)

## 4. Port scope / limits

Implemented, with the original's messages and ordering of checks:
`read_full` (the `readFull` helper), `MemoryBuffer::{create, read,
write, flush, release}`, `MMapBuffer::{create, read, write, flush,
remap, release}` — the `nMReMap` function is `MMapBuffer::remap`.

Precise gaps forced by `#![forbid(unsafe_code)]` + std-only:

1. **No real `mmap`.** `MMapBuffer` models the mapping with an owned
   `Vec<u8>` loaded at create and written back at `flush`. Lost
   versus the original: cross-process/cross-mapping visibility of
   writes before a flush, page-cache persistence of unflushed
   writes, and zero-copy access. The create-time length checks,
   zero-fill, region semantics, and flush end-state match.
2. **Region bounds.** The native `nRead`/`nWrite` do no bounds
   checking at all (the JNI array functions validate the Java side;
   a bad native offset is a wild access). The port validates both
   sides and returns a `"region out of bounds"` error — a message
   that is the port's own, marked as such in the code.
3. **`close` failures.** The original checks `close(2)`'s result in
   `MemoryBuffer` create/flush (`"close failed"` / `"close file
   failed"`); std's `Drop`-based close cannot report errors, so
   those two throws have no equivalent.
4. **`MemoryBuffer::flush`** uses `write_all` (looped) where the
   original issues one `write(2)` and throws on a short count; the
   successful end state is identical, the port is just harder to
   fail spuriously.
5. Raw-pointer identity (`jlong` addresses) has no meaning in the
   port; buffers are owned values, `release` consumes them.

## 5. Tests

`tests/semantics.rs` — written, **not run** (UNVERIFIED — awaiting
CI): `read_full` full/short/zero behaviour; MemoryBuffer zero-fill +
file sizing, negative-length rejection before file creation,
same-length load, mismatch message, region round-trip and bounds,
flush persistence; MMapBuffer load/mismatch messages, flush
persistence, remap grow (zero-fill) / shrink / flush-extends-file.

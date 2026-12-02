# mmkv-rs

A pure-Rust, zero-dependency port of the **Tencent MMKV** on-disk
key-value format, reverse-engineered from the `libmmkv.so` shipped in
the SnapTube APK. `#![forbid(unsafe_code)]`, no external crates
(CRC-32 is implemented in `src/crc32.rs`).

> **Verification status: UNVERIFIED — awaiting CI.**
> This crate was written in write-only mode under a user rule of
> *no local builds or tests*. The unit and integration tests in this
> repository were written alongside the code but have **not been run
> locally**; they are to be executed by GitHub Actions. Do not treat
> any test in this tree as passing until CI says so.

## 1. ELF census — `libmmkv.so` as analysed

| fact | value |
|---|---|
| path in APK | `lib/arm64-v8a/libmmkv.so` |
| size | 597,000 bytes |
| format | ELF64 LSB, AArch64, stripped, BuildID `94e09e1afd4c1dc8d91a54cc2a1ab59e0cd2b4b1` |
| SHA-256 (first 16) | `3850acf55b2c29bd…` |
| SONAME | `libmmkv.so` |
| NEEDED | `liblog.so`, `libz.so`, `libm.so`, `libdl.so`, `libc.so` |
| dynamic symbols | 685 entries, most of them statically-linked libc++ (`std::__ndk1`) and the MMKV C API below |
| version string | `v1.3.14` (the `version()` export returns a pointer to this string; also the log format `version %s, page size %d, arch %s`) |
| compiler | Android clang 19.0.0 (r530567d, +pgo/+bolt/+lto) |
| source files named in strings | `MMKV.cpp`, `MMKV_IO.cpp`, `MMKV_Android.cpp`, `MiniPBCoder.cpp`, `MemoryFile.cpp`, `MemoryFile_Android.cpp`, `MemoryFile_Linux.cpp`, `InterProcessLock.cpp`, `InterProcessLock_Android.cpp`, `ThreadLock.cpp` |
| JNI | **No `Java_…` exports at all.** The only JNI entry point is `JNI_OnLoad` @ `0x36710` (948 B), which registers the natives dynamically — consistent with the Java side, where every native is declared on `com.tencent.mmkv.MMKV` and takes the native handle (`J`) as its first argument. |

### C API exports (the JNI-registered surface, from `.dynsym`)

```
0x3b5c0 572 mmkvInitialize_v1      0x3d5a8 348 reKey
0x3b7fc  16 mmkvInitialize         0x3d704 240 cryptKey
0x3b80c 1144 getMMKVWithID         0x3d7f4 352 checkReSetCryptKey
0x3bc84 376 getDefaultMMKV         0x3d954 368 valueSize
0x3bdfc  40 mmapID                 0x3dac4 380 writeValueToNB
0x3be24 368 encodeBool             0x3dc40 400 allKeys
0x3bf94 376 encodeBool_v2          0x3ddd0 352 containsKey
0x3c10c 368 decodeBool             0x3df30  16 count
0x3c27c 368 encodeInt32            0x3df40  12 totalSize
0x3c3ec 376 encodeInt32_v2         0x3df4c  12 actualSize
0x3c564 368 decodeInt32            0x3df58 340 removeValueForKey
0x3c6d4 368 encodeInt64            0x3e0ac 528 removeValuesForKeys
0x3c844 376 encodeInt64_v2         0x3e2bc  16 clearAll
0x3c9bc 368 decodeInt64            0x3e2cc  16 mmkvSync
0x3cb2c 368 encodeDouble           0x3e2dc  16 clearMemoryCache
0x3cc9c 384 encodeDouble_v2        0x3e2ec  16 pageSize
0x3ce1c 368 decodeDouble           0x3e2fc  12 version
0x3cf8c 480 encodeBytes            0x3e308  12 trim
0x3d16c 496 encodeBytes_v2         0x3e314  12 mmkvClose
0x3d35c 588 decodeBytes            0x3e320   4 mmkvMemcpy
                                   0x3e324 1076 backupOne
                                   0x3e758 1076 restoreOne
                                   0x3eb8c 308 backupAll
                                   0x3ecc0 308 restoreAll
                                   0x3edf4  12 enableAutoExpire
                                   0x3ee00  12 disableAutoExpire
                                   0x3ee0c  12 enableCompareBeforeSet
                                   0x3ee18  12 disableCompareBeforeSet
                                   0x3ee24 708 removeStorage
```

The `_v2` encode variants take one extra `int` — the per-key expiration
duration in seconds (Java `encode*_2 (J String value I)`), matching the
`enableAutoKeyExpire` / expire log strings.

Imports worth noting: `crc32` (from libz — the meta digest is zlib
CRC-32), `mmap`/`msync`/`flock`/`ftruncate` (memory-mapped data file),
`getauxval` (feature detection for the ARMv8 CRC32/AES instructions).

## 2. Encryption verdict — **AES support IS present in this build**

Evidence, all from this binary:

- Exports `reKey`, `cryptKey`, `checkReSetCryptKey`; Java natives
  `isEncryptionEnabled()`, `cryptKey()`, `reKey(String)`,
  `checkReSetCryptKey(String)`.
- Statically linked OpenSSL ARMv8 AES routines exported as
  `openssl_aes_armv8_set_encrypt_key` @ `0x61f40`,
  `openssl_aes_armv8_encrypt` @ `0x621e0`,
  `openssl_aes_armv8_set_decrypt_key` @ `0x62160`,
  `openssl_aes_armv8_decrypt` @ `0x62240`.
- Strings: `reKey to a aes key`, `reKey with new aes key`,
  `reKey to no aes key`, `setting new aes key`, `reset aes key`,
  `armv8 AES instructions is supported`,
  `armv8 AES instructions is not supported`.

**Port decision:** AES is *not* implemented. The key schedule/mode
details are only partially recoverable statically, and a wrong AES is
worse than none. Instead, the crate detects an encrypted store — a
non-zero IV ("vector") recorded in the `.crc` meta file — and fails
with `Error::EncryptedStore`. Plaintext stores (zero IV) are fully
supported.

## 3. On-disk format — as recovered

### 3.1 Data file `<id>`

| offset | size | content |
|---|---|---|
| 0 | 4 | `actual_size`, u32 little-endian: number of valid bytes after this header |
| 4 | `actual_size` | the entry log |
| 4 + `actual_size` | rest | unused / pre-allocated tail (the file is page-size mmap'd and grown in the native build) |

Entry log — append-only, MiniPB (protobuf-varint) coded:

```text
entry       := varint32 total_len, key_field, value_field
key_field   := varint32 key_len, key bytes (UTF-8)
value_field := varint32 value_len, value payload
total_len   := len(key_field) + len(value_field)
```

Semantics on replay: later entries win; an entry with an **empty
value payload is a tombstone** that deletes the key.

Value payloads:

| type | payload |
|---|---|
| bool | varint32, 0 or 1 |
| i32 | varint32 of the value cast to u32 |
| i64 | varint64 of the value cast to u64 |
| f32 | 4 bytes, little-endian IEEE-754 |
| f64 | 8 bytes, little-endian IEEE-754 |
| String | raw UTF-8 bytes |
| bytes | raw bytes |

### 3.2 Meta file `<id>.crc`

Fields (all little-endian), as implemented by this port. The offsets
through `actual_size` are **binary-derived** (REA audit of
`libmmkv.so`, correcting an earlier revision of this table — see the
changelog in §8):

| offset | size | field |
|---|---|---|
| 0 | 4 | `crc_digest` — CRC-32 (zlib) of data bytes `[4, 4 + actual_size)` |
| 4 | 4 | `version` — meta-info version (this port writes 4) |
| 8 | 4 | `sequence` — bumped on each full write-back |
| 12 | 16 | `iv` — AES initialisation vector; all-zero = plaintext |
| 28 | 4 | `actual_size` (u32) |
| 32 | 8 | reserved (zero) |
| 40 | 8 | `flags` (bit 0 in the public design: per-key expiration enabled) |
| 48 | 4 | `last_actual_size` |
| 52 | 4 | `last_crc_digest` |
| 56 | 72 | reserved (zero); file is 128 bytes as written by this port |

Evidence for the corrected rows: in `loadFromFile` (FUN_0014c3dc),
when a crypter exists and the meta version is > 1, the binary passes
`meta + 0xc` with length `0x10` to the crypter's set-vector — the IV
is the 16 bytes at offset **12**. In `readActualSize`
(FUN_0014cb34) the meta actual size is read as `puVar6[7]` — a u32
at index 7, i.e. offset **28** — and formatted with `%u`. (The old
table's u64 size at offset 16 would have sat *inside* the IV.) The
native meta struct is at least **112 bytes**: the reset path in
`loadFromFile` copies it qword-by-qword through index `0xd`
(14 qwords). This port's 128-byte file remains compatible with that
bound. The native offsets of `flags` and the last-confirmed pair
were not pinned down by the audit; their placement above remains
this port's choice.

Load behaviour implemented here, following the native log messages:
the meta file is authoritative for the actual size when present
(the header's copy is the "old style" fallback); the CRC is verified
against the valid region; on mismatch the caller chooses
`Recovery::Strict` (error), `Recovery::Recover` (keep the longest
valid entry prefix and truncate) or `Recovery::Discard` (start empty).

### 3.3 Evidence and limits — read this before trusting §3

**Seen in this binary** (strings / symbols / disassembly):

- `.crc` suffix appended to the data path; `crc32` imported from libz.
- `loading [%s] with %zu actual size, file size %zu, InterProcess %d, meta info version:%u`
- `loading [%s] with crc %u sequence %u version %u`
- `[%s] increase sequence to %u, crc %u, actualSize %u`
- `[%s] actual size %u, meta actual size %u` and
  `oldStyleActualSize %u not equal to meta actual size %lu` — i.e. a
  legacy header size *and* a meta size exist, and they can disagree.
- `check [%s] error: lastActualSize %u, lastActualCRC %u`,
  `m_crcDigest[%u] != m_metaInfo->m_crcDigest[%u]`,
  `check crc [%s] fail, crc32:%u, m_crcDigest:%u`,
  `meta file [%s] in specious state, version %u, flags 0x%llx` —
  meta carries digest, version, sequence, a u64 flags word and a
  last-confirmed size/CRC pair.
- `MiniPBCoder.cpp`, `InvalidProtocolBuffer malformed varint32` —
  protobuf-varint coding of the log.
- `file is new, don't need a full writeback [%s], just update meta file`,
  `there's no need to trim %s…`, `trimming %s from %zu to %zu, actualSize %zu` —
  append-mostly writes, meta-only updates, full write-back/trim exist.
- Expiration: `deleting expired key [%s] in mmkv [%s], due date %u`,
  `enableAutoKeyExpire`, `filterExpiredKeys` (the `_v2` encoders).
- Java callbacks `onMMKVCRCCheckFail` / `onMMKVFileLengthError`
  returning an `MMKVRecoverStrategic` (`OnErrorDiscard` /
  `OnErrorRecover`, both present as dex enums).

**Known from the public MMKV design** (consistent with all of the
above, but *not* independently re-derived from this stripped binary):
the exact entry framing of §3.1 (total-length prefix + two
length-delimited fields), the tombstone-by-empty-value rule, and the
payload codings of §3.1. The field layout of §3.2 through
`actual_size` has since been re-derived from the binary by the REA
audit (see §3.2); the offsets of `flags` and the last-confirmed pair
remain public-design placement, not binary-derived.

**Not recovered:** the native meta struct's exact total size and tail
padding (the REA audit proved a lower bound of 112 bytes; this port
writes 128 bytes with a zeroed tail), the AES mode
and key-derivation details, the multi-process/ashmem wire behaviour,
and the expiration timestamp coding used by the `_v2` encoders. Those
are documented gaps, not guesses dressed as facts.

## 4. Java API surface (from `classes5.dex`, `com.tencent.mmkv.MMKV`)

Recovered with androguard from the APK's dex. The class implements
`SharedPreferences`; names below are the dex names (the APK is
obfuscated, so some helpers appear as single letters in the dex —
only the stable public/native names are listed).

- Lifecycle: `initialize` (native `jniInitialize`), `mmkvWithID`
  (native `getMMKVWithID (String, int mode, String cryptKey, String rootPath, long expectedCapacity)`),
  `mmkvWithIDAndSize`, `defaultMMKV` (`getDefaultMMKV`),
  `mmkvFromAshmemID` (`getMMKVWithAshmemFD`), `close`, `onExit`,
  `pageSize()`, `version()`, `mmapID()`, `removeStorage`,
  `backupOneToDirectory` / `backupAllToDirectory`,
  `restoreOneMMKVFromDirectory` / `restoreAllFromDirectory`,
  `isFileValid`, `checkContentChangedByOuterProcess`.
- Typed access (native handle-first): `encodeBool/Int/Long/Float/
  Double/String/Bytes/Set` + `encode*_2` expiration variants;
  `decodeBool/Int/Long/Float/Double/String/Bytes/StringSet`;
  SharedPreferences spelling: `getBoolean/getInt/getLong/getFloat/
  getString/getStringSet`, `putBoolean/…/putStringSet` via `edit()`,
  `contains`, `remove`, `clear`, `getAll` (documented in-string as
  intentionally unsupported: *"getAll() not implement because
  type-erasure inside mmkv"*).
- Store ops: `allKeys`, `containsKey`, `count`, `totalSize`,
  `actualSize`, `valueSize`, `writeValueToNB`, `removeValueForKey`,
  `removeValuesForKeys`, `clearAll`, `clearAllWithKeepingSpace`,
  `clearMemoryCache`, `sync`, `trim`, `lock/unlock/tryLock`.
- Crypto: `reKey`, `cryptKey`, `checkReSetCryptKey`,
  `isEncryptionEnabled`.
- Expiration/compare: `enableAutoKeyExpire`, `disableAutoKeyExpire`,
  `isExpirationEnabled`, `enable/disableCompareBeforeSet`,
  `isCompareBeforeSetEnabled`.
- Callbacks: `mmkvLogImp`, `onMMKVCRCCheckFail`,
  `onMMKVFileLengthError`, `onContentChangedByOuterProcess`;
  enums `MMKVLogLevel`, `MMKVRecoverStrategic`; plus
  `MMKVContentProvider` and `ParcelableMMKV` for multi-process use.
  The app itself also wraps MMKV in
  `com.dywx.dyframework.storage.mmkv.SharedPreferencesLazyProxy`
  (classes2.dex).

### Mapping to this port

| Java / native | this crate |
|---|---|
| `mmkvWithID`, `getMMKVWithID` | `Mmkv::open(dir, id)` |
| `defaultMMKV` | `Mmkv::default_instance(dir)` (id `mmkv.default`, a string present in the binary) |
| `encodeBool/Int/Long/Double/Bytes/String` | `set_bool / set_i32 / set_i64 / set_f64 / set_bytes / set_string` (+ `set_f32`, `set_u64`) |
| `decode*` | `decode_*` (checked, `Option`) and `get_*` (Java-style, with default) |
| `containsKey` / `allKeys` / `count` | `contains_key` / `all_keys` / `count` |
| `totalSize` / `actualSize` / `valueSize` | `total_size` / `actual_size` / `value_size` |
| `removeValueForKey(s)` | `remove` / `remove_many` |
| `clearAll` | `clear_all` |
| `sync` | `sync` |
| `trim` (compaction aspect) | `compact` (full write-back) |
| `onMMKVCRCCheckFail` + `MMKVRecoverStrategic` | `Recovery::{Strict, Recover, Discard}` + `Error::CrcMismatch` |
| `version()` | `native_version()` → `"1.3.14"` |
| `reKey` / `cryptKey` / encryption | **not ported** — `Error::EncryptedStore` on detection |

## 5. Scope

**Covered:** open/create of the file pair, append-only varint log,
replay, core types (bool, i32, i64, u64, f32, f64, String, bytes),
remove / remove-many / clear, compaction (full write-back), CRC
validation with strict/recover/discard strategies, encrypted-store
detection.

**Not covered:** AES encryption (see §2), per-key expiration
(`_v2` encoders, `enableAutoKeyExpire`), string sets
(`encodeSet`/`decodeStringSet`), multi-process locking and ashmem,
backup/restore-to-directory helpers, mmap (the port uses plain file
I/O and rewrites the header + meta on every mutation — a deliberate
simplification; the on-disk result is the same shape).

## 6. Usage

```rust
use mmkv::Mmkv;
use std::path::Path;

let mut kv = Mmkv::open(Path::new("/tmp/demo"), "settings")?;
kv.set_string("user", "turjaun")?;
kv.set_i64("score", 42)?;
kv.set_bool("dark", true)?;
assert_eq!(kv.get_i64("score", 0), 42);
kv.remove("dark")?;
kv.sync()?;
# Ok::<(), mmkv::Error>(())
```

## 7. Tests (written, not yet run — see status banner)

- `src/crc32.rs`: CRC check vectors (`"123456789" → 0xCBF43926`), chunked vs one-shot.
- `src/pb.rs`: canonical varint encodings, varint64 round-trip, truncated varint error.
- `src/meta.rs`: meta round-trip + documented field offsets.
- `src/lib.rs`: hand-computed entry framing (`"a" → bool true` =
  `04 01 61 01 01`), replay later-wins + tombstone.
- `tests/integration.rs`: per-type round-trips, persistence across
  reopen, append/replay, remove/clear, byte-level format (header,
  entry bytes, meta CRC/actual-size offsets), CRC corruption
  detection, recover-prefix, encrypted-store rejection, type
  mismatch, compaction, default instance id.

## 8. Changelog

- **REA-audit correction — `.crc` meta layout (breaking).** The
  §3.2 layout from offset 12 was refuted by decompilation of
  `libmmkv.so` (`loadFromFile` FUN_0014c3dc, `readActualSize`
  FUN_0014cb34): the AES IV is at offset **12** (16 bytes), not 24,
  and the meta `actual_size` is a **u32 at offset 28**, not a u64 at
  offset 16. The crate now reads/writes that layout, and
  encrypted-store detection tests the IV at offset 12 (previously it
  read offset 24 — only the IV's last 4 bytes — so detection could
  miss encrypted stores). **API change:** `MetaInfo::actual_size`
  changed type from `u64` to `u32` to match the native field.
  Meta files written by the previous revision of this port are not
  layout-compatible with the corrected one.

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

## 2. Encryption verdict — **AES-128-CFB-128, present and now ported**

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

**Mode pinned by decompilation/disassembly of the crypter**
(REA/Ghidra evidence plus AArch64 disassembly of this exact binary;
the crypter is MMKV's `AESCrypt`):

- **Constructor @ ELF `0x5fa14`**: zeroes the object, copies the key
  to `this+0x18` with length `min(key_len, 16)`, copies the vector
  to `this+0x28` with length `min(vec_len, 16)` (no vector ⇒ the
  `+0x18` bytes are copied to `+0x28`), allocates a 244-byte key
  schedule at `this+0x8`, and tail-calls the AES **encrypt**-key
  setup with `bits = 0x80`. ⇒ **AES-128 only; the key is the raw
  `cryptKey` bytes truncated to 16 and zero-padded — no KDF, no
  hashing.**
- **`setVector` @ `0x5fb04` / `getVector` @ `0x5fb74`**: the vector
  lives at crypter+0x28; `setVector` also zeroes the u32 byte
  counter at crypter+0x4. `loadFromFile` (FUN_0014c3dc) feeds it the
  16 bytes at **meta offset 12** — the IV is the `.crc` field of §3.2.
- **Encrypt wrapper @ `0x5fb84`** tail-calls the core @ `0x60dd8`
  with `(in, len, out, key_schedule, this+0x28, this+0x4)`. That
  core is OpenSSL `CRYPTO_cfb128_encrypt` (encrypt direction): on
  `num == 0` it AES-encrypts the ivec in place, then per byte
  `out = in ^ ivec[num]`, stores `out` back into `ivec[num]`, and
  sets `num = (num + 1) & 0xf`. **Decrypt wrapper @ `0x5fbb4`**
  tail-calls the twin core @ `0x60f7c`, identical except it stores
  the *input* byte into `ivec[num]`. ⇒ **CFB with a 128-bit segment
  (CFB-128)**, using only the block-encrypt direction (hence only an
  encrypt key schedule is ever built).
- The stream is **one continuous CFB stream over the whole data
  region**: the `(ivec, num)` state carries across appends in a
  session, and a fresh open resets it to the meta IV. The meta CRC
  is over the stored (ciphertext) bytes — `checkFileCRCValid`
  (FUN_001405a0) CRCs the mmap'd file directly.
- IV generation @ `0x5fbe4` fills 16 bytes from four `rand()` words
  seeded with `time()`/`srand()` — a weak generator this port
  deliberately does **not** copy (it uses clock/pid/counter-seeded
  xorshift64*; an IV needs uniqueness per key, not secrecy).
- The `reKey` export @ `0x3d5a8` (REA-decompiled) is a JNI shim
  building a `std::string` from the key bytes and calling the core
  `MMKV::reKey` @ FUN_00151100; empty/null key ⇒ the no-key path.

**Port:** `src/aes.rs` implements AES-128 from FIPS-197 and CFB-128
with the exact `(ivec, num)` carry semantics above, std-only.
`Mmkv::open_with_crypt_key` decrypts / adopts encryption,
`Mmkv::re_key` mirrors `reKey`, `crypt_key()` mirrors `cryptKey()`.
Opening an encrypted store without a key still fails with
`Error::EncryptedStore`; with a **wrong** key the ciphertext CRC
passes (it covers ciphertext), so the guard is strict replay of the
decrypted log — failure is reported as `Error::WrongCryptKey`.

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
value payload is a tombstone** that deletes the key — now
**binary-evidenced on both the write and the load side** (see the
closed tombstone verdict in §3.3).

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

Fields (all little-endian), as implemented by this port. All
offsets and the total size are now **binary-derived** (REA audit of
`libmmkv.so` for the fields through `actual_size`; the phase-3 E4
decompile-all pass for the rest — correcting earlier revisions of
this table, see the changelog in §8). The file is exactly
**112 bytes**:

| offset | size | field |
|---|---|---|
| 0 | 4 | `crc_digest` — CRC-32 (zlib) of data bytes `[4, 4 + actual_size)` |
| 4 | 4 | `version` — meta-info version (this port writes 4) |
| 8 | 4 | `sequence` — bumped on each full write-back |
| 12 | 16 | `iv` — AES initialisation vector; all-zero = plaintext |
| 28 | 4 | `actual_size` (u32) |
| 32 | 4 | `last_actual_size` |
| 36 | 4 | `last_crc_digest` |
| 40 | 64 | reserved (zero) |
| 104 | 8 | `flags` (bit 0 in the public design: per-key expiration enabled) |

Evidence for the corrected rows: in `loadFromFile` (FUN_0014c3dc),
when a crypter exists and the meta version is > 1, the binary passes
`meta + 0xc` with length `0x10` to the crypter's set-vector — the IV
is the 16 bytes at offset **12**. In `readActualSize`
(FUN_0014cb34) the meta actual size is read as `puVar6[7]` — a u32
at index 7, i.e. offset **28** — and formatted with `%u`. (The old
table's u64 size at offset 16 would have sat *inside* the IV.) The
remaining rows and the total were pinned by the phase-3 E4 pass
(SnapTube RE folder, `11-native-libraries-coverage.md`): the
MMKV_IO.cpp check lambda (FUN_0014d42c) reads `last_actual_size`
(u32 @ **32**) and `last_crc_digest` (u32 @ **36**) and passes them
to `checkFileCRCValid`, and `loadMetaInfoAndCheck` (FUN_0014c920)
passes meta qword [0xd] as the `flags 0x%llx` argument — `flags` is
the u64 at offset **104**. The load/repair copies span exactly
qwords [0]…[0xd] (14 qwords) and no decompiled function accesses
the meta struct at or beyond offset **112**, so the native total is
exactly 112 bytes. (An earlier revision of this port wrote 128
bytes — the native 112 plus 16 trailing bytes nothing reads — with
`flags` @ 40 and the last-confirmed pair @ 48/52; those placements
are refuted.)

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
length-delimited fields) and the payload codings of §3.1. (The
tombstone-by-empty-value rule was in this list until the tombstone
wave of 2026-12-02 re-derived it from the binary — see below.) The
field layout of §3.2 through
`actual_size` has since been re-derived from the binary by the REA
audit (see §3.2). The offsets of `flags` and the last-confirmed pair
and the exact total size were pinned later still, by the phase-3 E4
decompile-all pass (see §3.2) — the full §3.2 layout is now
binary-derived.

**Not recovered:** the multi-process/ashmem wire
behaviour, and the expiration timestamp coding used by the `_v2`
encoders. Those are documented gaps, not guesses dressed as facts.
(The native meta struct's exact total size was in this list until
the phase-3 E4 pass recovered it: exactly 112 bytes — see §3.2.)
(The AES mode and key handling *were* recovered in the encryption
wave — see §2.)

**Tombstone — CLOSED, binary-evidenced (tombstone wave,
2026-12-02).** The question left open by the encryption wave and by
REA-audit item A14 is settled: **a tombstone record exists, and it
is an entry for the key with a zero-length value field** — but only
the *singular* remove path appends one; the *plural* path deletes
by full write-back. The traced chain (ELF vaddrs; Ghidra 12.2
decompilation of this exact binary, driven headless — the REA CLI's
compiled runtime was unavailable in that session, so the same
Ghidra provider REA wraps was called directly):

- *Entry points.* The C-API exports `removeValueForKey` @ `0x3df58`
  and `removeValuesForKeys` @ `0x3e0ac` both funnel into the
  core below; the null-value branch of `encodeBytes` @ `0x3cf8c`
  (a `set` with a null value) lands in the same core.
- *Singular remove core* FUN_00140f68 (ELF `0x40f68`): takes the
  thread lock, calls `checkLoadData` (FUN_0014d708), delegates to
  FUN_00150460 (ELF `0x50460`), unlocks. FUN_00150460 looks the key
  up in the live dictionary (plain dict, or the crypto dict when a
  crypter exists at this+0xc0); **only if the key is present** it
  appends — with the statically-constructed *empty* buffer as the
  value — and only then erases the dictionary node (node extract +
  `operator_delete`, or erase-by-key FUN_001507cc / FUN_00150734).
  The append is `appendDataWithKey` FUN_00150864 (ELF `0x50864`)
  in every branch: the crypto branch calls it directly; the plain
  branch calls it through FUN_0014ff80 (ELF `0x4ff80`, which builds
  the key's MMBuffer and forwards) or FUN_001501ec (ELF `0x501ec`,
  which rebuilds the key MMBuffer from the dictionary node's stored
  file position and forwards). The appended bytes are therefore
  exactly §3.1's framing with `value_len = 0`:
  `varint total_len, varint key_len, key bytes, 0x00`. That is the
  tombstone. (The encryption wave stopped one level too high: the
  append lives in FUN_00150460's callees, not in FUN_00140f68
  itself.)
- *Plural remove core* FUN_001432b4 (ELF `0x432b4`, called by
  `removeValuesForKeys` with the key vector): a **one-element**
  vector delegates straight to FUN_00140f68 — the tombstone path
  above. With **two or more** keys it appends *nothing*: it erases
  each present key's node from the dictionary in memory, and if at
  least one key was actually removed it calls `fullWriteback`
  FUN_0014cd5c (ELF `0x4cd5c`), which serialises **only the live
  dictionary** (total size summed over live nodes) and rewrites
  the file through FUN_0014e5cc / `expandAndWriteBack`
  FUN_0014e3e0 — deleted keys are simply absent from the rewritten
  log. The same live-only rewrite is what a full write-back always
  does, so tombstones never survive one.
- *Load side.* `loadFromFile` FUN_0014c3dc clears the dictionary
  and replays the region through the MiniPBCoder map decode, whose
  inner loop is FUN_00159d18 (ELF `0x59d18`): per entry it reads
  the key field, then the value field's position/length; **if the
  value length is 0 it finds the key in the map and erases it**
  (node extract + delete), otherwise it inserts/assigns the
  (offset, length) pair. So a tombstone in the log deletes the key
  on load, exactly as §3.1 states.

  Port consequences (this wave): `remove` already appended the
  empty-payload entry and replay already treated it as a deletion —
  both are now evidence-backed, and byte-level tests pin them.
  `remove_many` was changed to mirror the native split: one key →
  tombstone append; ≥ 2 keys → in-memory erase + full write-back
  with no tombstone entries (no write at all when none of the keys
  is present).

- *Per-type payloads:* only the Bytes path was traced end-to-end in
  the REA audit (A11). The bool/i32/i64/f32/f64 codings in §3.1
  remain public-design knowledge, consistent with the MiniPB
  framing the binary demonstrably uses, but not individually
  decompiled per type in this pass.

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
| `reKey` / `cryptKey` / `checkReSetCryptKey` / encryption | `re_key` / `crypt_key` / `check_re_set_crypt_key` / `open_with_crypt_key` (AES-128-CFB-128, §2); `Error::EncryptedStore` when no key is given, `Error::WrongCryptKey` when the key fails the replay guard |

## 5. Scope

**Covered:** open/create of the file pair, append-only varint log,
replay, core types (bool, i32, i64, u64, f32, f64, String, bytes),
remove / remove-many / clear, compaction (full write-back), CRC
validation with strict/recover/discard strategies, and
**AES-128-CFB-128 encryption** (§2): open with a crypt key,
re-key / decrypt-back via `re_key`, plaintext adoption of
encryption, wrong-key guard.

**Not covered:** per-key expiration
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
  reopen, append/replay, remove/clear, tombstone verdict tests
  (singular remove appends the exact tombstone bytes and replays as
  a deletion; a hand-built log with an empty-value entry loads as
  deleted; `remove_many` with ≥ 2 keys full-write-backs with no
  tombstone entries, with 1 key it appends one), byte-level format (header,
  entry bytes, meta CRC/actual-size offsets), CRC corruption
  detection, recover-prefix, encrypted-store rejection, type
  mismatch, compaction, default instance id.
- `src/aes.rs`: AES-128 FIPS-197 known-answer vectors (Appendix B
  and the all-zero vector), NIST SP 800-38A CFB128-AES128 vectors
  (F.3.13, two segments, encrypt + decrypt), chunked-feeding
  equivalence (the `(ivec, num)` carry), key truncate/zero-pad.
- `tests/integration.rs` (encryption): encrypted store round-trip
  (set → close → reopen with the same key → values read back,
  append-after-reopen stream continuation, on-disk ciphertext
  contains no plaintext keys, meta IV non-zero at offset 12),
  wrong key → `Error::WrongCryptKey`, `re_key` to a second key and
  back to plaintext, plaintext store adopting encryption when
  opened with a key, plaintext stores byte-unaffected.

## 8. Changelog

- **Meta-size correction wave — meta total 112 bytes, tail offsets
  pinned (breaking).** The phase-3 E4 pass over the CI
  decompile-all of `libmmkv.so` (SnapTube RE folder,
  `11-native-libraries-coverage.md`) closed the meta layout past
  offset 28: `last_actual_size` is a u32 at offset **32** and
  `last_crc_digest` a u32 at offset **36** (MMKV_IO.cpp check
  lambda FUN_0014d42c, feeding `checkFileCRCValid`), and `flags`
  is the u64 at offset **104** (`loadMetaInfoAndCheck`
  FUN_0014c920 passes meta qword [0xd] as the `flags 0x%llx`
  argument). The load/repair copies span exactly qwords [0]…[0xd]
  and no decompiled function touches the struct at or beyond
  offset 112: **the native meta total is exactly 112 bytes**, not
  the 128 this port previously wrote (the extra 16 bytes were
  trailing bytes nothing reads). `META_FILE_SIZE` is now 112,
  `MetaInfo::encode`/`decode` use the pinned offsets, and decode
  rejects files shorter than 112 bytes. Meta files written by the
  previous revision of this port are not layout-compatible with
  the corrected one (same caveat as the REA-audit correction
  below). The repo INDEX total was likewise corrected in this
  wave: 339 CI-verified tests, not 332 (that figure was the
  unknowns-wave count).

- **Tombstone wave — tombstone question CLOSED (verdict: it
  exists).** Ghidra decompilation of the remove + write-back +
  load paths (full evidence chain in §3.3): the singular remove
  (FUN_00140f68 → FUN_00150460) appends an empty-value entry via
  `appendDataWithKey` FUN_00150864 before erasing the key in
  memory, and the load-side map decode FUN_00159d18 erases a key
  whose value length is 0. The plural remove (FUN_001432b4)
  appends nothing for ≥ 2 keys — it erases in memory and calls
  `fullWriteback` FUN_0014cd5c, which rewrites the file from the
  live dictionary only; a one-element plural remove delegates to
  the singular tombstone path. **Behaviour change:** `remove_many`
  now mirrors that split (1 key → tombstone append; ≥ 2 keys →
  erase + full write-back, no tombstones; no-op when no listed key
  is present) instead of appending one tombstone per key. The
  on-disk replay result is unchanged. New tests pin the tombstone
  bytes, the hand-built-log load handling, and both `remove_many`
  shapes.

- **Encryption wave — AES-128-CFB-128 ported (breaking-ish).**
  The §2 "AES not implemented" decision is reversed on new
  evidence: the crypter was decompiled/disassembled in this binary
  (constructor `0x5fa14`, `setVector` `0x5fb04`, encrypt core
  `0x60dd8`, decrypt core `0x60f7c`, `reKey` shim `0x3d5a8`) and the
  mode is pinned as AES-128 CFB-128 with a raw truncated/zero-padded
  key and the meta-IV stream model described in §2. New API:
  `Mmkv::open_with_crypt_key[_and_recovery]`, `re_key`,
  `check_re_set_crypt_key`, `crypt_key`, `is_encryption_enabled`,
  `aes` module; new error `Error::WrongCryptKey`;
  `Error::EncryptedStore` now means "encrypted, no key supplied".
  CRC semantics made explicit: the digest covers the stored bytes
  (ciphertext when encrypted), matching `checkFileCRCValid`.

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

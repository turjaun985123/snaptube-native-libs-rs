# pglarmor-rs

A pure-Rust, zero-dependency port of the **recovered API surface** of
ByteDance Pangle's **`libpglarmor.so`** — the "armor" native component
whose only job in the SnapTube APK is to run the Pangle SDK's
"cypher 4" payload encryption.

Reverse-engineered statically (readelf + Capstone disassembly +
androguard dex analysis; nothing executed, nothing downloaded) from
`lib/arm64-v8a/libpglarmor.so` in the SnapTube APK. No `unsafe`
(`#![forbid(unsafe_code)]`), no crates.

> **Verification status: UNVERIFIED — awaiting CI.** Per the project's
> write-only rule, the code and tests in this crate were written
> carefully but **not compiled or run locally**. Tests are shipped in
> `tests/` for GitHub Actions to execute.

## 1. ELF census (arm64)

- `lib/arm64-v8a/libpglarmor.so` — **68,776 bytes**, ELF64 AArch64,
  stripped, BuildID `4f077535b1a4fa29682cfd951d1e16eb5cd6c8a1`
- SONAME: `libpglarmor.so` (file name = SONAME, unlike `libvideo_v1.so`)
- NEEDED: `liblog.so`, `libz.so`, `libm.so`, `libdl.so`, `libc.so` —
  but every undefined dynamic symbol is `@LIBC`; no symbol from
  liblog/libz/libm/libdl is actually imported (vestigial linking; the
  gzip work of this scheme happens on the Java side, not natively)
- Undefined imports (13): `__cxa_finalize`, `__cxa_atexit`, `free`,
  `calloc`, `memset`, `__stack_chk_fail`, `time`, `srand`, `rand`,
  `__open_2`, `__errno`, `__read_chk`, `close` — a remarkably small
  surface: allocation, RNG, wall-clock, and one file read
- **Exactly one defined export**, and no `JNI_OnLoad` (registration is
  by name mangling only; no `RegisterNatives` anywhere):
  - `Java_com_bytedance_sdk_component_pglcrypt_PglCryptUtils_bc`
    @ **0x3564**, **68 bytes**
- `.comment` shows two toolchains: stock Android clang 14.0.7 / LLD
  14.0.7, and ByteDance's internal security toolchain
  `clang 9.0.0 (gitlab@git.byted.org:security/android-ndk-llvm.git …)`
- The armeabi-v7a sibling (47,100 bytes) has the same single export
  (`…_bc` @ 0x1C3B, 40 bytes) with near-identical imports
  (`srand48`/`lrand48` and plain `read` instead of `rand`/`__read_chk`)

## 2. Purpose verdict — with evidence

**Verdict: `libpglarmor.so` is the native cryptography core of the
Pangle (ByteDance) ad SDK's "cypher 4" message encryption. It encrypts
and decrypts byte payloads — in practice gzip-compressed JSON of ad /
app-log events — so they can be transported as
`{"message": <base64>, "cypher": 4}`. The "armor" is the heavy
obfuscation wrapped around that cipher, not a separate anti-tamper
product.**

Evidence:

- The only JNI export names its Java class:
  `com.bytedance.sdk.component.pglcrypt.PglCryptUtils` — "pgl crypt
  utils". Its dex fields are `CYPHER_VERSION = 4`, `KEY_MESSAGE =
  "message"`, `KEY_CYPHER = "cypher"`, and result codes
  `CRYPT_OK 0 / LOAD_SO_FAILED 501 / INPUT_INVALID 502 /
  COMPRESS_FAILED 503 / BASE64_FAILED 504 / ENCRYPT_FAILED 505 /
  DECRYPT_FAILED 506 / UNKNOWN_ERR 507`. Its log tag is `"ARMOR"`.
- Callers confirm the data flow: `PangleEncryptUtilsType4` (package
  `com.bytedance.sdk.component.embedapplog`) encrypts `JSONObject`
  event payloads through it, and `com.pgl.ssdk.aq` uses the
  no-wrap-Base64 variant.
- The encrypt path consumes randomness three ways (see §4): a strong
  signal of a real cipher with per-message random material, not of a
  checksum or a signature scheme. No hash/HMAC/AEAD library is linked
  or imported; no network, no file writes, no integrity-check strings
  or code paths were found — claims of anti-tamper / ad-request
  signing beyond this payload cipher are **not supported** by the
  evidence in this binary.

## 3. The JNI surface

```java
// com.bytedance.sdk.component.pglcrypt.PglCryptUtils (classes.dex)
public static native byte[] bc(int code, byte[] data);   // (I[B)[B
```

The 68-byte shim at 0x3564 dispatches on `code` only:

| code | target | meaning (from Java call sites) |
|-----:|--------|-------------------------------|
| 1010 (`0x3F2`) | wrapper 0xE5D8 → core 0x35A8 | encrypt (`cypher4Encrypt`) |
| 1011 (`0x3F3`) | wrapper 0xE71C → core 0x3EA8 | decrypt (`cypher4Decrypt`) |
| anything else | — | returns `null` immediately |

Both wrappers follow the same shape: `GetArrayLength` (JNI #171) +
`GetByteArrayElements` (#184) on the input, call the core as
`core(in_ptr, in_len, &out_len, 4)` — the literal `4` is
`CYPHER_VERSION` — then `NewByteArray` (#176) +
`SetByteArrayRegion` (#208) to copy the core's heap result out,
`free` it, and `ReleaseByteArrayElements` (#192). One asymmetry: only
the encrypt wrapper checks for a pending JNI exception afterwards
(helper at 0xEDEC = `ExceptionOccurred` #15 + `ExceptionClear` #17)
and returns `null` if one is pending.

### Java wrapper pipeline (fully recovered from classes.dex)

- `getInstance()` — singleton; `System.loadLibrary("pglarmor")`;
  on failure clears the static `euy` flag, after which every entry
  point returns `(501, null)`.
- `cypher4Encrypt(JSONObject)` → `{"message": …, "cypher": 4}` via:
- `cypher4EncryptWithNoWrapBase64(String)`: gzip-compress (UTF-8) →
  `cypher4Encrypt(byte[])` → Base64 `NO_WRAP` (flag 2).
- `cypher4Encrypt(byte[])`: null/empty → 502; `bc(1010, …)` null →
  505; else `(0, bytes)`.
- `cypher4Decrypt(String)`: Base64 decode (flags 0) → empty → 504;
  `bc(1011, …)` null → 506; gunzip → empty → 503; else `(0, string)`.
- The gzip helpers are the obfuscated-name private methods
  `ug(String) : byte[]` (compress) and `ug(byte[]) : String`
  (decompress), plain `java.util.zip` with 1024-byte buffers.

The class also exists in classes3.dex's string table only as a
reference; the defining copy is in classes.dex. (Both dex files were
parsed; the class definition and all callers above are from
classes.dex, plus the `com.pgl.ssdk.aq` caller in classes3.dex.)

## 4. Inside the native core — what the evidence shows

> **REA/Ghidra audit update (2026-12-02):** the original static-RE
> verdicts in this section — "cores are giant flattened functions" and
> "pointer encoding inconclusive / core transform unrecovered" — are
> **superseded**. A REA CLI v7.0.0 / Ghidra 12.2 decompiler audit
> (evidence: `~/workspace/snaptube-re/rea-audit/pglarmor-nms.md`)
> recovered the architecture, the pointer encoding, and the native
> primitive set. What remains unrecovered is only the VM-bytecode
> *composition* (see the end of this section). The crate's transform
> therefore stays explicitly `Unsupported` — see §5.

The two core transforms (encrypt 0x35A8, decrypt 0x3EA8) and the code
they pull in occupy most of `.text` (~50 KB of the 68 KB file) and are
**obfuscated**, but not in the way the first pass concluded:

- **The "cores" are tiny entry stubs into a bytecode VM — not giant
  flattened functions.** Each stub packs its arguments into a stack
  struct, seeds a state variable (encrypt: `0x280`; decrypt: `0x163`,
  `0x94`), and calls a single threaded-code bytecode VM interpreter,
  `FUN_00104460` (ELF 0x4460). Dispatch is: opcode = bytecode
  word & 0x3f, looked up in a 64-entry handler table at ELF 0x13B18,
  with handler = stored value − 0x3c4ae; each handler tail-continues
  through the interpreter, which passes itself as the continuation.
  The ~50 KB of `.text` that static RE read as "the cores" is the VM
  handler population plus native helper functions, which is why it
  had almost no `BL` structure. Two further VM entry stubs of a
  second module exist (states `0x16b`/`0xa7` and `0xd0`/`0x1f2`).
- **Pointer encoding — SOLVED.** The encoding is additive, with
  per-module constants: stored value − constant = real pointer.
  The core module's constant is `0x6481E8`; a second module uses
  `0x96AE30`. Decoded this way, the VM bytecode programs are located
  in `.rodata` at ELF 0x21A0 (encrypt) and ELF 0x25E0 (decrypt), and
  the handler table sits at ELF 0x13B18. The old "mystery addend
  `0x45D16`, repeated dozens of times in `.data.rel.ro`" is an
  encoded handler pointer (table entry 15), not core data.
- **XOR-obfuscated strings.** No meaningful plaintext strings exist
  in the binary. The one string the code was observed to materialise
  is decoded by the helper at 0x3334,
  `dst[i] = src[i] ^ key[i]` while `key[i] != 0`, from `.rodata`
  ciphertext `2D C7 BE B7 1B 5A 1D D8 41 00 3C 40` with key
  `02 A3 DB C1 34 2F 6F B9 2F 64 53 2D` → **`/dev/urandom`**.
- **Randomness (encrypt only).** The function at 0xE840 decodes that
  path once (guarded by an atomic flag), opens it read-only and reads
  with `__read_chk`, retrying both open and read on `EINTR` (errno 4).
  It is called twice, both times from inside the encrypt core
  (0x3800, 0x382C). The encrypt core additionally runs
  `srand(time(0))` and then twelve `rand()` draws, each reduced
  modulo `min(some_length, 0xFF)` and used both as an index into the
  input buffer and as a stored byte — i.e. it builds a 12-entry
  `(index, byte)` sample table from the plaintext and passes it
  onward (at 0x3AAC with count `0xC`). The decrypt core calls neither
  the urandom reader nor `rand`. (REA note: the urandom read loop
  retries on both `EINTR` (4) **and** `EAGAIN` (11); the `rand()`
  claim itself was not re-verified by the REA audit.)
- A `.data` callback table (slots at 0x18330…) hands the core plain
  helper pointers (memcpy-like copy at 0x3364, the urandom reader,
  the exception checker, …) interleaved with the encoded VM pointer
  block decoded above.
- **Primitives recovered by REA/Ghidra** (all decompiled; none were
  visible to the earlier static RE):
  - **AES** — S-box at ELF 0x2B70 verified byte-identical to the
    standard AES S-box, Rcon table at ELF 0x2C70. Two key schedules
    selected by a flag: Nk=8 / Nr=14 = **standard AES-256**, and
    Nk=4 / Nr=6 = a **reduced-round AES-128 variant** (nonstandard).
  - **TEA** at ELF 0x4068 — 8-byte block, delta `0x9e3779b9`, with
    its additions in MBA-obfuscated form.
  - **Repeating 8-byte-key XOR** at ELF 0x41C8, key
    `11 73 93 17 2a ae f5 ad` at ELF 0x2130 (reached through the same
    encoded-pointer scheme).
  - **Byte quicksort** at ELF 0xECAC (recursive partition sort over a
    byte array).
- **Still unknown — the composition.** Which primitive(s) the
  encrypt/decrypt VM programs invoke, in which mode of operation,
  and how the keys are derived and wired (urandom bytes, the
  `rand()` sample table, the 8-byte XOR key, any AES/TEA keys) lives
  in the encoded VM bytecode at ELF 0x21A0 / 0x25E0 and was **not**
  recovered. Precisely: **primitives identified, composition not yet
  recovered.** A working reimplementation is still not possible from
  the audit alone; the next step would be a VM-bytecode lifter.

## 5. Port scope

Implemented (in `src/`):

- `bc(code, data)` — the recovered dispatch: unknown op code →
  `BcError::UnknownOpCode` (the native `null`); op 1010/1011 →
  `BcError::UnsupportedCoreTransform` (see non-goals).
- Result-code constants (`CRYPT_OK` … `UNKNOWN_ERR`), `OP_ENCRYPT`,
  `OP_DECRYPT`, `CYPHER_VERSION`, `KEY_MESSAGE`, `KEY_CYPHER`.
- `cypher4_encrypt_bytes(so_loaded, input)` — the Java wrapper's
  byte-level encrypt entry point with its exact error mapping
  (501 / 502 / 505 / 0).
- `xor::xor_decode` — the native XOR string codec with its exact
  key-driven length semantics, plus the recovered `/dev/urandom`
  vector (`URANDOM_CIPHER`, `URANDOM_KEY`, `urandom_path()`).
- `base64` — standard-alphabet Base64 for the two Android modes the
  Java pipeline uses (decode flags 0, `NO_WRAP` encode), included
  because the crate is zero-dependency.

Explicit non-goals — **not faked, not approximated**:

- The cypher-4 core transforms themselves (encrypt/decrypt of actual
  payloads). The native primitives are now identified (AES-256 and a
  reduced-round AES-128 variant, TEA, an 8-byte-key repeating XOR, a
  byte quicksort — see §4), but the VM-bytecode composition — mode of
  operation and key-derivation wiring — is not yet recovered, so the
  transform is **not** implemented: any payload passed to `bc` with a
  valid op code gets an explicit `UnsupportedCoreTransform` error.
- The gzip stage of the Java string pipeline (plain `java.util.zip`
  in the original; reimplementing DEFLATE is out of scope for a
  zero-dependency surface port).
- JNI glue: this is a safe Rust API mirroring the recovered shapes,
  not a loadable `.so` replacement.
- Anything about the rest of the Pangle SDK (`com.pgl.ssdk`, the
  `libbuffer_pgl` / `libfile_lock_pgl` siblings) — different
  libraries, not this one.

## 6. Layout

```text
src/lib.rs     — constants, BcError, bc() dispatch, cypher4_encrypt_bytes()
src/xor.rs     — the recovered XOR string codec + /dev/urandom vector
src/base64.rs  — standard Base64 (Android DEFAULT decode / NO_WRAP encode)
tests/recovered_surface.rs — dispatch, constants, XOR vector, Base64
                             vectors, wrapper error mapping
```

Tests were written but **not run** (write-only rule): verification
status is **UNVERIFIED — awaiting CI**.

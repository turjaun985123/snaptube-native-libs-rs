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

## 4b. Workstream-4 deep dive (2026-12-02) — the native core is
## recovered; the VM composition is definitively not (statically)

A second, targeted pass (Ghidra 12.2 headless decompilation —
decompile-all plus 120 force-created functions covering every VM
handler; whole-`.text` BL census via raw opcode scan; Capstone
disassembly of the cores, stubs and interpreter; ELF relocation
decoding of every table; a Python simulation of the one NEON
sequence; evidence scripts and dumps in
`~/workspace/snaptube-re/pgl-w4/`) recovered substantially more than
the audit — including the complete native encrypt transform — and
also established, with concrete evidence, exactly where static
recovery stops. **Verdict: outcome B. `bc()` stays
`UnsupportedCoreTransform`; nothing below is guessed into code.**

### 4b.1 The native encrypt core at ELF 0x3720 — FULLY recovered

The encrypt VM program does its cryptographic heavy lifting in one
native helper, reached through the `.data` callback table (slot
0x18350). `FUN_00103720(uint len, byte *in, byte *out)` (1,704 bytes,
decompiled in full) is, step for step:

1. **Guard:** returns −1 unless `len % 8 == 0` and `in != NULL`
   (so the VM program necessarily pads or otherwise handles
   arbitrary gzip lengths *in bytecode* — see 4b.4).
2. **IV (8 bytes):** 8 bytes read from `/dev/urandom` (helper
   0xE840), then bytes 4..8 are overwritten with the constant
   `A3 E1 EA F4` (LE bytes of the dword at `.rodata` 0x218C,
   reached via slot 0x183B8). IV = `urandom[0..4] ‖ A3 E1 EA F4`.
   (Two more `.rodata` dwords are loaded via slots 0x183A8/0x183B0:
   the qword at 0x2100 is overwritten by the urandom read before
   use, and the dword at 0x2190, `0xFBACCD9A`, is overwritten in
   step 6 before it is read — both are dead loads, most likely
   obfuscator padding.)
3. **TEA key (16 bytes):** a second `/dev/urandom` read of 16 bytes
   (`rnd16`); the key words are `k[i] = BE32(rnd16[4i..4i+4])`.
4. **CBC-style TEA layer:** for each 8-byte block,
   `block ^= IV; block = TEA_encrypt(key, block, rounds); IV = block`,
   where `rounds = 16 + 4 * (LE32(IV₀[0..4]) % 5)` ∈ {16,20,24,28,32}
   is computed **once per message** from the initial IV (the loop
   back-edge at 0x3950 skips the recomputation at 0x387C — verified
   in the disassembly, matching the decompilation). TEA itself is
   the function at 0x4068: big-endian block I/O, `sum` stepping by
   delta `0x9E3779B9`, and the nonstandard round function
   `v0 += ((v1<<4 ^ v1>>5) + v1) ^ (sum + k[sum & 3])`,
   `v1 += ((v0<<4 ^ v0>>5) + v0) ^ (sum + k[(sum>>11) & 3])`
   (additions MBA-obfuscated in the binary) — **not** textbook TEA.
5. **Sample table:** `srand(time(0))`, then 12 draws of
   `idx = rand() % min(len, 0xFF)`; `indices[i] = idx`,
   `samples[i] = out[idx]` — bytes of the *ciphertext* produced in
   step 4. The indices are copied and sorted with the byte
   quicksort at 0xECAC, and the sorted buffer is passed to the
   second-module VM stub at 0xEAF8 (see 4b.4), which returns a
   count `cnt`.
6. **Post-XOR mask:** for each position `pos` in `0..len`: if
   `pos` equals the next unconsumed entry of the sorted index
   buffer and fewer than `cnt` entries have been consumed, the
   byte is left alone; otherwise
   `out[pos] ^= samples[pos % 12]`. (The sampled ciphertext bytes
   thus stay readable at their own positions and serve as the
   mask keystream for everything else.)
7. **Trailer (32 bytes appended; total output `len + 32`):**
   - the 12 index bytes, after swapping `indices[5]` with
     `rnd16[3]`;
   - `rnd16` XOR the 8-byte key of 4b.2 repeated twice (the binary
     builds this 16-byte mask with a NEON shift/zip sequence using
     the tables at 0x2070/0x20A0/0x20C0; simulating that exact
     sequence in Python yields `key ‖ key`, byte for byte);
   - `IV[0..4] XOR 11 73 93 17` (the first four bytes of the same
     8-byte key, loaded as the dword at 0x2130).

   Steps 2–7 are everything a decryptor needs *for this layer*:
   key, IV, rounds, indices and samples are all recoverable from
   the trailer and the constant `A3 E1 EA F4`.

### 4b.2 The AES layer components — recovered, placement unknown

- Key expansion at 0xEEBC: flag `== 1` → Nk=4 / Nr=6 (reduced-round
  AES-128 variant); otherwise Nk=8 / Nr=14 (standard AES-256).
  Block encryption at 0xF0F4.
- Context init at 0xEE88 (52 bytes, via callback slot 0x18370):
  `keyexp(ctx, key, 1)` — always the reduced-round variant — then
  copies a 16-byte counter to `ctx + 0xB0`.
- CTR encryption at 0xF680 (via slot 0x18378): a textbook AES-CTR —
  encrypt the 16-byte counter block at `ctx + 0xB0`, XOR the
  keystream into the buffer in place, increment the counter as a
  128-bit big-endian integer.
- The repeating-XOR helper at 0x41C8 (`buf[i] ^= key[i & 7]`, key
  from slot 0x183D8 → 0x2130) is a standalone native routine.
- **None of these has a native caller** (whole-`.text` BL census:
  AES-CTR, AES-init, XOR and the 0x3720 core are called from
  nowhere in native code; TEA 0x4068 has exactly one call site,
  inside 0x3720). They are invoked, if at all, by VM bytecode
  through the native-call trampolines at 0x43C4 (2-arg) and 0x43E4
  (3-arg), which call a function pointer stored in a VM struct and
  write the result back. Which programs call which helpers, with
  what keys/counters/buffers, is bytecode-level information.

### 4b.3 The VM instruction set — format recovered, semantics not

Force-decompiling all handlers (116 unique entry points across the
five handler tables at 0x13B18 ×64, 0x13A18 ×32, 0x13D18 ×64,
0x13F18 ×9, 0x13F60 ×64 — every entry decodes with the same
−0x3C4AE) shows the architecture precisely:

- The bytecode is a stream of **32-bit words**; opcode =
  `word & 0x3F`; the interpreter at 0x4460 dispatches only the
  first word — **each handler tail-dispatches the next handler
  itself** (threaded code), advancing a PC kept in the VM frame.
- Handlers operate on a **register file of 64-bit slots** in the VM
  frame and on two per-program **data pools** (the stub arguments
  at `.data.rel.ro` 0x139E8/0x139F0 for encrypt, 0x14088/0x14090
  for decrypt, 0x140C0–0x140D8 for the second module).
- **Operand fields are bit-permuted inside each word, per opcode.**
  Worked example — handler 0x9868 (table 0x13B18, op 15),
  decompiled in full: it extracts a destination register index as
  `((w >> 0x1B) & 0x10) | ((w >> 0x11) & 0xF)`, a source register
  index as `((w >> 0xC) & 0x10) | ((w >> 0x1B) & 0xF)` (note the
  overlapping bit fields), and a 16-bit immediate by gathering
  eleven separate bit slices of `w`, then executes
  `reg[dst] = reg[src] + (i64)(i16)imm` and tail-dispatches.
  Every other arithmetic/load/store/branch handler has its own
  permutation of this kind; there is no shared operand layout to
  exploit.
- The shared handler 0xE51C (17 opcodes of table 0x13B18)
  decompiles to an empty return — a handler that does not
  tail-dispatch, i.e. VM halt.
- Program inventory (word counts): encrypt 272 words at 0x21A0,
  decrypt 234 words at 0x25E0–0x2988, second module 40 words at
  0x29E0, 36 words at 0x2A80 (entry of stub 0xE964), 24 words at
  0x2B10 (entry of stub 0xEAF8), and a 12-word segment at 0x29B0.

### 4b.4 Why static recovery stops here (the definitive blockers)

1. **The composition lives entirely in the bytecode.** Output
   allocation and length, any padding of the arbitrary-length
   gzip payload to a multiple of 8 (the native core at 0x3720
   rejects other lengths), the call order and arguments for the
   native helpers of 4b.1/4b.2, whether AES-CTR wraps the TEA
   layer or serves a different purpose, and the output length
   written back through the JNI wrapper — all of it is decided by
   the 272/234-word programs, whose operand encoding is
   per-opcode bit permutation (4b.3). Recovering it means lifting
   ~116 MBA-obfuscated handlers one by one and reconstructing two
   programs' control flow — a dedicated lifter project, not an
   audit step. No handler decompilation references the `.data`
   callback slots directly, so even the set of helpers each
   program uses cannot be enumerated statically.
2. **The data pools are not decoded.** The pools the stubs pass
   to the interpreter contain relocation addends that are not
   image pointers (encrypt pool: `0x10522F8`, then `0x103E38C`
   spaced +0x20/+0x20/+0x20/+0xC; decrypt pool: `0x6B8230`, then
   `0x6AE40C` spaced +0x14/+0x20/+0x20/+0x14/+0x14; second module:
   `0x58BA50`, `0x582488`, `0x1010F68`, `0x10079BC`). They are
   evidently addresses in some VM-internal space, but no static
   evidence in the binary fixes the decoding.
3. **There is no native TEA decrypt.** The BL census shows TEA at
   0x4068 is called only from the encrypt core, and none of the
   116 handler decompilations contains the TEA delta or the
   decrypt initial sum `0xC6EF3720`. The decrypt program's TEA
   inversion is therefore composed from VM arithmetic opcodes
   (or the layer is inverted some other way) — either way it
   exists only as bytecode.
4. **The second-module stub 0xEAF8 is a black box of the same
   kind.** The encrypt core depends on its return value (the
   `cnt` bound in step 6 — consistent with a distinct-index
   count over the sorted sample indices, but that reading is an
   inference from the call site, **not** evidence) and possibly
   on in-place edits to the sorted buffer. Its program is 24
   words of the same encoded bytecode at 0x2B10, run with no data
   pools.
5. **No known plaintext/ciphertext pair exists to check against.**
   Payloads are runtime-generated event JSON (prior JADX analysis
   of every `PglCryptUtils` caller; this pass also grepped the
   APK's `assets/` for `cypher` payloads — none). Any
   reimplementation written today would be unverifiable as well
   as unrecovered, and a wrong-but-plausible composition is worse
   than an explicit `Unsupported`.
6. **Dynamic confirmation is out of scope for this environment:**
   the library is an arm64 Android (bionic) `.so` with no
   executable harness available here, and all project RE to date
   is static-only.

What would unblock it: a VM-bytecode lifter (transcribe the ~116
handlers, emulate the two programs plus the second module's),
or dynamic traces from a device/emulator run. Until one of those
exists, the honest state is: **the native cryptographic core of
cypher 4 is recovered (4b.1–4b.2); the bytecode composition that
wires it into `bc(1010/1011)` is not, and the specific reasons are
items 1–4 above.**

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
  payloads). The native cryptographic core is now recovered in full
  (the TEA-variant CBC layer with its sample-table post-XOR and
  32-byte trailer at 0x3720, AES-CTR + reduced-round AES key
  expansion, the 8-byte-key repeating XOR — see §4b), but the
  VM-bytecode composition that wires those helpers into
  `bc(1010/1011)` — call order, padding, AES placement, decrypt-side
  TEA inversion — is definitively not recoverable by static
  analysis, for the itemised reasons in §4b.4. The transform is
  therefore **not** implemented: any payload passed to `bc` with a
  valid op code gets an explicit `UnsupportedCoreTransform` error.
  No part of §4b's recovered core was ported into code, because
  without the composition it cannot be exercised or verified as
  `bc()` behaviour and would invite misuse as if it were the
  recovered transform.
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

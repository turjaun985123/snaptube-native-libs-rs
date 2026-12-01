# fastmd5-rs

A pure-Rust, zero-dependency port of SnapTube's **`libfastmd5_v1.so`** —
the tiny native accelerator for the Java class
**`com.twmacinta.util.MD5`** (Timothy W. Macinta's "Fast MD5"
implementation, bundled into the SnapTube APK), with a complete
from-scratch RFC 1321 MD5 hasher built around the ported transform.

> **Verification status: UNVERIFIED — awaiting CI.** Per the project's
> CI-only rule, the code and tests in this crate were written without
> local builds; `cargo test` / `cargo clippy` are to be run by GitHub
> Actions. Nothing in this README claims a local test pass.

Reverse-engineered statically (Capstone disassembly + androguard dex
analysis; the `.so` and APK were never executed). Sibling port used as
the format model: `~/workspace/libvideo-rs` (see
`~/workspace/snaptube-re/libvideo-REPORT.md`).

## Verdict up front

**The MD5 is 100% standard RFC 1321 — no deviation anywhere.** The
native library contains *only the block transform*; the initial state,
buffering and padding live on the Java side and are equally standard.
Evidence is itemised in §4.

## 1. ELF census

### arm64-v8a (the analysed build)

| fact | value |
|---|---|
| file | `apk/lib/arm64-v8a/libfastmd5_v1.so`, 6,792 bytes |
| type | ELF64 LSB shared object, AArch64, stripped |
| BuildID | `d270208a1aa5d9707a122e3589ee430b08afb5df` |
| sha256 | `53304fa74f8e237cd5707ee91214202eab7f689d5dc2ef43f785089f17a9f6b7` |
| SONAME | `libfastmd5_v1.so` (its real name — not renamed, unlike libvideo) |
| NEEDED | `liblog.so`, `libc.so`, `libm.so`, `libdl.so` (none actually called — see below) |
| compiler | Android clang 19.0.0 (r530567d, LLD 19.0.0), NDK r28b |
| `.text` | vaddr `0x5e8`, size `0xb20` (2,848 bytes) |
| PLT imports | only `__cxa_finalize`, `__cxa_atexit`, `__stack_chk_fail` (all `@LIBC`) |
| relocations | 3 `R_AARCH64_RELATIVE` (.data.rel.ro / .fini_array), 3 PLT jumps |

**ALL dynsym entries (5):**

| # | name | value | size | type |
|---|---|---|---|---|
| 0 | *(null)* | — | — | — |
| 1 | `__cxa_finalize` | UND | 0 | FUNC |
| 2 | `__cxa_atexit` | UND | 0 | FUNC |
| 3 | `__stack_chk_fail` | UND | 0 | FUNC |
| 4 | **`Java_com_twmacinta_util_MD5_Transform_1native`** | **`0x638`** | **2768** | FUNC |

The single export occupies `0x638..0x1108` — i.e. almost the whole of
`.text`. The 0x50 bytes before it (`0x5e8..0x638`) are the usual
`_init`/`_fini`-style registration stubs that tail-call
`__cxa_finalize`/`__cxa_atexit` via the PLT at `0x1110`. There are **no
other functions, no data tables, and no strings** in the library beyond
the dynsym names, the SONAME/NEEDED names and the `.comment` toolchain
banner — all MD5 constants are immediates inside the one function.

### armeabi-v7a (census only, not disassembled)

4,908 bytes, ELF32 ARM, BuildID `a727bbfe3a0d26eae4fd925310914a937c9bf6b3`,
same SONAME, same single export
`Java_com_twmacinta_util_MD5_Transform_1native` @ `0x445` (Thumb),
size 2060; NEEDED additionally lists `libstdc++.so` and the dynsym also
imports `__stack_chk_guard`. Same design, 32-bit build.

## 2. The JNI function — full recovery

Disassembly: 692 instructions, fully decoded. Instruction mix is a
fingerprint by itself: 264 `add`, 64 `ror`, 63 `movk`, 47 `eor`,
33 `and`, 32 `bic`, 32 `orr`, 16 `orn` — and only **three** indirect
calls (`blr`), all JNI vtable calls. No calls to libc/libm at all.

### JNI vtable calls (offsets are the canonical `JNINativeInterface` byte offsets)

| at | vtable offset | index | function | arguments as passed |
|---|---|---|---|---|
| `0x6a8` | `0x5d8` | 187 | `GetIntArrayElements` | `(env, state_array, NULL)` → `jint*` |
| `0x6d4` | `0x640` | 200 | `GetByteArrayRegion` | `(env, buffer_array, offset, length, alloca_buf)` |
| `0x10cc` | `0x618` | 195 | `ReleaseIntArrayElements` | `(env, state_array, elems, 0 /* JNI copy-back */)` |

### Recovered pseudocode

```c
// Java: private native void Transform_native(int[] state, byte[] buffer,
//                                            int offset, int length)
// JNI:  (JNIEnv *env, jobject thiz /* unused */, jintArray state,
//        jbyteArray buffer, jint offset, jint length) -> void
void Transform_native(JNIEnv *env, jobject thiz, jintArray jstate,
                      jbyteArray jbuffer, jint offset, jint length) {
    // stack buffer sized by the *requested length*, rounded up to 16 —
    // this alloca is why the Java side caps chunks at 65536 bytes.
    uint8_t *buf = alloca((length + 15) & ~15);

    jint *s = (*env)->GetIntArrayElements(env, jstate, NULL);
    uint32_t a = s[0], b = s[1], c = s[2], d = s[3];   // ldp pairs @0x6b8

    (*env)->GetByteArrayRegion(env, jbuffer, offset, length, buf);

    if (length >= 64) {                                // cmp/b.lo @0x6d8
        for (size_t off = 0; off + 64 <= length; off += 64) {
            // 64 fully-unrolled RFC 1321 steps over the 16 little-endian
            // words at buf+off, then feed-forward: state += (a,b,c,d).
            // (loop tail @0x1094..0x10ac: off += 0x40; while (off+0x3f < length))
            MD5_STEP_ROUND_1..4(a, b, c, d, LE_WORDS(buf + off));
        }
    }
    s[0] = a; s[1] = b; s[2] = c; s[3] = d;            // stp pairs @0x10c0
    (*env)->ReleaseIntArrayElements(env, jstate, s, 0);
    // stack-canary check, return void
}
```

Notes on the recovery:

* The second JNI argument (`thiz`/`clazz`) is never read — from the
  native code alone it is indistinguishable whether the method is
  static; the dex (§3) shows it is an **instance** method.
* There is no error return and no exception checking: an out-of-range
  `offset`/`length` makes `GetByteArrayRegion` throw on the Java side,
  which the native code does not intercept.
* A trailing partial block (`length % 64`) is copied to the stack but
  **never transformed** — the loop condition is exactly
  `off + 63 < length` (unsigned), i.e. `floor(length/64)` blocks.
* The state is loaded once and stored once around the whole multi-block
  loop; per-block feed-forward adds are folded into the register
  choreography (the final steps of each block add into the four state
  registers `w28/w20/w26/w19`, which are also the registers initially
  loaded from, and finally stored from, the `int[4]`).

## 3. Java/Kotlin side (classes5.dex; classes4.dex only references it)

Obfuscation note: member names in the shipped dex are R8-shortened;
the original twmacinta names are given in brackets where the mapping is
certain from the code shape.

```java
package com.twmacinta.util;

public class MD5State {                 // the state holder
    byte[] buffer;                      // 64-byte staging buffer
    long   count;                       // total bytes fed
    int[]  state;                       // 4 chaining words
    MD5State() {                        // *** initial state, dex-verified ***
        buffer = new byte[64];
        count  = 0;
        state  = new int[] { 1732584193,      // 0x67452301
                             -271733879,      // 0xEFCDAB89
                             -1732584194,     // 0x98BADCFE
                             271733878 };     // 0x10325476
    }
    MD5State(MD5State other) { /* deep copy */ }
}

public class MD5 {
    MD5State a;                         // [state]  working state
    MD5State b;                         // [finals] cached finalised copy
    static byte[] c;                    // [padding] 0x80 then 63 zeros (clinit)
    static boolean d;                   // native library loaded OK
    static boolean e;                   // native load not yet attempted
    static final char[] f;              // hex digits "0123456789abcdef"

    private native void Transform_native(int[] state, byte[] buffer,
                                         int offset, int length);   // ([I [B I I)V

    MD5(Context ctx) { if (e) l(ctx); d(); }        // ensure lib, then Init
    static void l(Context ctx) { d = m(ctx); e = false; }   // [initNativeLibrary]
    static boolean m(Context ctx) {                 // [loadNativeLibrary]
        return o.as5.d(ctx, "fastmd5_v1");          // SnapTube custom loader,
    }                                               // cf. libvideo's loader

    void h(MD5State st, byte[] buf, int off, int len) {     // [Update core]
        // count += len; top up st.buffer and transform it if it fills;
        // then, native path (d == true):
        //     Transform_native(st.state, buf, off, chunk) in chunks of
        //     at most 65536 bytes straight from the caller's array;
        //   pure-Java path (d == false):
        //     e(st, buf, off + n*64, scratch16) once per 64-byte block;
        // finally stage the <64-byte tail into st.buffer.
        // (quirk: the entry clamp is `if (len - off > buf.length)
        //   len = buf.length - off;` — benign for all in-range callers)
    }
    void k(byte[] buf, int off, int len) { h(a, buf, off, len); }  // Update([BII)
    void j(byte[] buf, int len)          { h(a, buf, 0, len); }    // Update([BI)
    void i(byte[] buf)                   { k(buf, 0, buf.length); }// Update([B)
    void f(byte b)  { j(new byte[]{b}, 1); }                        // Update(B)
    void g(int v)   { f((byte)(v & 0xff)); }                        // Update(I)

    byte[] c() {                                                    // [Final]
        // finalise a COPY: bitlen = (count << 3, count >> 29);
        // padlen = (count & 63) < 56 ? 56 - (count & 63)
        //                            : 120 - (count & 63);
        // h(copy, c /*padding*/, 0, padlen); h(copy, lenBytes, 0, 8);
        // cache copy in b; return b(copy.state, 16);
    }
    void d() { a = new MD5State(); b = null; }                      // [Init/reset]

    void a(byte[] buf, int off, int[] out) { /* decode: 64 bytes ->
        16 little-endian ints */ }
    byte[] b(int[] state, int length) { /* encode: ints -> LE bytes */ }
    void e(MD5State st, byte[] buf, int off, int[] x) { /* pure-Java
        Transform fallback: decode via a(), 64 steps with the same K
        constants (first four seen in bytecode: 0xD76AA478, 0xE8C7B756,
        0x242070DB, 0xC1BDCEEE), feed-forward into st.state */ }

    static String n(byte[] bytes) { /* [asHex] lowercase hex via f */ }
    static byte[] o(Context ctx, File file) { /* [getHash] stream the
        file through an MD5-filter InputStream (o.pb6) with a
        clamp(fileLength, 512, 65536)-byte buffer; null if !exists,
        FileNotFoundException propagates as thrown */ }
}
```

**Return form, settled:** the native function returns `void` and
mutates the `int[4]` state in place. Digests leave the class as raw
`byte[16]` (little-endian state encoding) from `Final()`/`getHash()`,
or as a **lowercase** hex `String` from the static hex helper — the
digit table in `<clinit>` is exactly `"0123456789abcdef"`.

## 4. Standard-or-deviant evidence

| MD5 component | where it lives | evidence | verdict |
|---|---|---|---|
| Initial state | Java `MD5State.<init>` | constants `0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476` in dex | RFC ✓ |
| K table (64) | native immediates | 63 constants built by `mov`+`movk`, the 64th (`0xffff5bb1`) by `mov w8, #-0xa44f` @`0x8a0`; multiset == RFC table, none missing, none extra | RFC ✓ |
| Rotations (64) | native `ror` | 64 `ror`s; amounts (as `32-s`) are exactly the 16 RFC values ×4 each (incl. four `ror #9` = s 23 in round 3) | RFC ✓ |
| Round functions | native boolean ops | round 1 `(b&c)\|(~b&d)` (`and`/`bic`/`orr`, first step @`0x6ec`); round 4 `c ^ (b \| ~d)` (`orn`+`eor`, tail) | RFC ✓ |
| Message schedule | native loads | 16 LE words per block via `ldp`; rounds 2–4 permutations are compiler-scheduled loads — see "not recovered" below | consistent |
| Feed-forward | native | state registers stored back after the step sequence per block; Java fallback `e()` does the same adds explicitly | RFC ✓ |
| Padding | Java `Final()` + `c[]` | `0x80` + zeros, pad to 56 mod 64 (`56-rem` / `120-rem`), 8-byte LE bit length (`count<<3`, `count>>29`) | RFC ✓ |
| Digest encoding | Java `b([I I)` | little-endian byte order | RFC ✓ |
| Hex form | Java `n([B)` + `f[]` | `"0123456789abcdef"` — lowercase | — |

First native step, for the record (@`0x6ec`–`0x72c`): `F = (w20 & w26) |
(~w20 & w19)` over state words (b, c, d); sum starts from `w28` (a),
adds message word 0 and `K[0] = 0xd76aa478` (built @`0x6f8`/`0x708`),
rotates by `ror #0x19` (= rotate-left 7), adds `b`. Textbook step 0.

## 5. What is NOT recovered (explicitly)

* The armeabi-v7a build was censused but **not disassembled**
  instruction-by-instruction; same-design is asserted from identical
  export/descriptor/role, not from a v7a disassembly.
* Inside the arm64 transform, the exact per-step message-word
  permutation for rounds 2–4 was not traced instruction-by-instruction
  (the compiler interleaves the `ldp` preloads); standardness there
  rests on the K/rotation/round-function evidence, the identical Java
  fallback in the same class, and the library's known upstream
  provenance — not on a step-by-step schedule trace.
* Which SnapTube features call `MD5.getHash`/`Update` (dex callers
  outside `com.twmacinta.util`) was not enumerated; only the library's
  own API surface was recovered.
* Register-level choreography of the multi-block feed-forward is
  summarised, not proven step-by-step (see §2 note).

## 6. The Rust port

`src/lib.rs` — `#![forbid(unsafe_code)]`, zero dependencies:

| Rust API | mirrors |
|---|---|
| `transform_native(&mut state, buffer, offset, length)` | the JNI export exactly: `floor(length/64)` blocks from `offset`, partial tail ignored, panics on out-of-range region (JNI throws) |
| `transform_block(&mut state, block)` | one 64-step block + feed-forward |
| `decode_block` / `encode` | Java helpers `a` (LE decode) / `b` (LE encode) |
| `Md5State` | Java `MD5State` (`state`, `buffer`, `count`) |
| `Md5` (`update`, `update_range`, `update_byte`, `update_int`, `finalize`, `finalize_hex`, `reset`, `count`) | Java `MD5` Update/Final/Init family; `finalize` works on a copy, like the original |
| `md5(data)` / `md5_hex(data)` / `as_hex(bytes)` | one-shot digest; lowercase hex (Java `n`) |

Tests (`tests/rfc1321.rs` + unit tests in `lib.rs`): the seven RFC 1321
§A.5 vectors (including the 56-byte boundary case), the
quick-brown-fox vectors, padding-boundary lengths
0/1/54/55/56/57/63/64/65/119/120/121/127/128/129/1000 fed
byte-at-a-time, in 7-byte chunks and via offset updates (all must equal
the one-shot digest), the 1,000,000×`a` vector (also streamed in
65536-byte chunks, the Java native-chunk size), 1 MiB streaming
consistency, `transform_native` floor/offset semantics, non-consuming
`finalize`, `update_int` low-byte semantics, and the out-of-range panic.

**Status: UNVERIFIED — awaiting CI** (see the banner at the top).

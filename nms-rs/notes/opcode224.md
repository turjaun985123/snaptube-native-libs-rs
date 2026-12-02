# Opcode 224 — full transcription (workstream A, 2026-12-02)

Extends `vm_lift.py` / `vm_emu.py`. All addresses are ELF vaddrs
(Ghidra addresses are `+0x100000`: `FUN_0012a380` = ELF `0x2A380`).

## 1. The cipher layer is AES — the "TEA-family" label was wrong

The nested program (bytecode ELF `0xF0E0`, stub `FUN_0012b15c`)
calls three native functions through its fn-pointer table at ELF
`0x50F90` (decoded from poolA_sub[0] with the `-0xD11888` constant):
`[+0x00] = 0x2A380`, `[+0x08] = 0x2AE68`, `[+0x10] = 0x1C214`
(base64), `[+0x18] = 0x2B0D4` (pad). `0x2A380` and `0x2AE68` are
**AES**, proven by four independent witnesses:

* the table at ELF `0xE64E` is the standard AES S-box, byte for
  byte (`63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76 …`);
* the table at ELF `0xE750` is the AES round-constant sequence
  stored as big-endian `u32`s (`1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80,
  0x1b, 0x36`);
* the tables at ELF `0xE78C` used by `FUN_0012a754` hold
  `{x, 2x, 3x}` triples at stride 6 — the MixColumns coefficient
  table;
* key sizes are 128/192/256 with expanded-word counts 44/52/60
  and final-round key offsets `+0xA0/+0xC0/+0xE0` (Nr 10/12/14).

### 1a. `FUN_0012a380` (ELF `0x2A380`) — AES key expansion

Signature: `(key_src x0, expanded_out x1, bits w2)`. Returns
without writing for any bit count other than 128/192/256.

Ghidra pseudocode (artifact `0x12a380.c`) and Capstone
disassembly of `0x2A380..0x2A4F4` agree instruction-for-instruction:

| Fact | Pseudocode | Disassembly cross-check |
|---|---|---|
| `Nk` = 4/6/8, total words `Nw` = 44/52/60 for 128/192/256 | `uVar8`/`lVar5` initialised per branch | `cmp w2,#0x80/#0x100/#0xc0`; `mov w20,#4/#6/#8`; `mov w8,#0x2c/#0x34/#0x3c` |
| flag set only for 256 | `bVar3 = 1` only in the `0x100` branch | `mov w21,#1` only at `0x12a3d8`; `mov w21,wzr` in the other two |
| initial words are byte-swapped loads of the key | `uVar4 = bswap32(load)` composed of shifts | loop at `0x12a3f0`: `ldur w12,[x9,#-3]`, `rev w12,w12`, `str w12,[x11],#4` — words are held in **big-endian domain** |
| per `i` in `Nk..Nw`: `t = w[i-1]` | main loop, `uVar4 = param_2[uVar8-1]` then updated | `ldur w0,[x9,#-4]` with `x9 = out + i*4` |
| `i % Nk == 0` ⇒ `t = SubWord(RotWord(t)) ^ Rcon[(i-1)/Nk]` | `uVar2 = i/Nk` remainder test; `FUN_0012a324(uVar4 >> 0x18 \| uVar4 << 8)`; `(&DAT_0010e750)[(i-1)/Nk] ^ t` | `0x12a420`: `udiv w8,w24,w20; msub` (remainder); zero-remainder path at `0x12a448`: `ror w0,w0,#0x18` (= RotWord in BE domain), `bl 0x12a324`, `sub w8,w24,#1; udiv; ldr w8,[x25,w8,uxtw#2]` with `x25 = 0x10e750`, `eor` |
| `Nk == 8 && i % Nk == 4` ⇒ `t = SubWord(t)` only | `else if (bVar3 & (i - i/Nk*Nk) == 4) FUN_0012a324()` (Ghidra drops the argument) | `0x12a42c`: `cmp w8,#4; cset w8,eq; and w8,w21,w8; cmp #1; b.ne` skips the `bl 0x12a324` at `0x12a440` |
| `w[i] = w[i-Nk] ^ t` | `uVar4 = *param_2 ^ uVar4; param_2[uVar8] = uVar4` | `0x12a460`: `ldr w8,[x19]; eor w0,w8,w0; str w0,[x19,x22,lsl#2]` |

`FUN_0012a324` (ELF `0x2A324`) is SubWord: four S-box lookups
(table base `0x10e64e` in the disassembly, nibble-indexed) packed
into the word's four bytes (`bfi` chain at `0x12a36c..0x12a374`).

The anti-tamper tail at `0x12a47c` (constants `0xf8`/`0x13d`, a
`madd`/`mul` self-check that falls through to the second body
range `0x12a4dc..0x12a4f3` on mismatch) does not touch the
expanded key; it is the same guard pattern seen elsewhere in
this binary and is not part of the cipher.

### 1b. `FUN_0012a97c` (ELF `0x2A97C`) — AES block encrypt

Signature: `(in x0, out x1, expanded_key x2, bits w3)`. Structure
read off the decompilation (`0x12a97c.c`, ~1,050 lines, fully
unrolled): initial `FUN_0012a4f4` (AddRoundKey — state byte
`col*4+row` ^= round-key word byte, big-endian order), then
rounds of SubBytes (`FUN_0012a5c8`, S-box over all 16 bytes),
ShiftRows (the byte permutation applied inline / via `a64_TBL`
with index vector `0x0504070600030201…`), MixColumns
(`FUN_0012a754`), AddRoundKey at `+0x10` per round. Rounds at
key offsets `0x10..0x90` run for every key size; `+0xA0/+0xB0`
only when bits != 128 (Nr 12); `+0xC0/+0xD0` only when bits ==
256 (Nr 14); the final AddRoundKey is at `expanded + Nr*16`
(the decompilation's `param_3 + lVar8*4` with `lVar8` =
`0x28/0x30/0x38` words). This is textbook AES encryption.

### 1c. `FUN_0012ae68` (ELF `0x2AE68`) — CBC driver

This function has **no Ghidra function body** in the CI artifacts
(it sits in the gap between `FUN_0012a97c`'s end `0x2AE67` and
`FUN_0012af68`), so it was transcribed from Capstone
disassembly of `0x2AE68..0x2AF68` directly:

* `tst x1,#0xf; b.eq` — if `len % 16 != 0`, return 0.
* Args: `x0 = in`, `x1 = len`, `x2 = out`, `x3 = expanded_key`,
  `w4 = bits`, `x5 = iv`.
* `memcpy(sp, x5, 16)` (`bl 0x11630c` = the `memcpy` at ELF
  `0x1630C`) — the chaining value starts as the IV.
* Per block (`x25 = len >> 4` iterations): `memcpy(sp+0x10, in,
  16)`; `eor v0.16b, v1.16b, v0.16b` over the two stack slots
  (block ^= chain); `FUN_0012a97c(sp+0x10, tmp, expanded, bits)`;
  `memcpy(out, tmp, 16)`; `memcpy(sp, tmp, 16)` (chain :=
  ciphertext); pointers += 16. Returns 1.

So the mode is **AES-CBC, no internal padding** (padding is
`FUN_0012b0d4`'s job: `pad = 0x10 - (len & 0xf)` bytes of value
`pad`, into a `len + pad + 1` allocation whose extra trailing
zero byte is outside the returned length).

### 1d. Cross-validation of the transcription

`notes/oracle224.py` implements the cipher from this
transcription (key expansion written in the BE-word form above)
and passes, byte-exact:

* FIPS-197 AES-256: key `000102…1f`, pt `00112233445566778899aabbccddeeff`
  → `8ea2b7ca516745bfeafc49904b496089`;
* FIPS-197 AES-128: → `69c4e0d86a7b0430d8cdb78070b4c55a`;
* SP 800-38A CBC-AES256 first block: key `603deb…dff4`, IV
  `000102…0f`, pt `6bc1bee2…172a` → `f58c4c04d6e5f1ba779eabfb5f7bfbd6`.

## 2. The nested program's call sequence (model-emulator trace)

From `vm_emu.py` (subprogram, 177 steps), with the wrapper
projections verified against the wrapper disassembly at ELF
`0x355C8..0x356BC`:

1. `FUN_0012b0d4(work, 81, &padded)` → 96 bytes.
2. `calloc(1, 98)` → output buffer; `out[0] = 3`,
   `out[1] = <nested stub's byte argument>` (outer desc byte;
   0 in the trace).
3. `FUN_0012a380(base, frame+64, 256)` — expand the 32 key bytes
   at `base` into the 240-byte frame buffer.
4. `FUN_0012ae68(padded, 96, out+2, frame+64, 256, base+32)` —
   CBC-encrypt with the 16 IV bytes at `base + 32`.
5. `free(padded)`; `FUN_0011c214` size-then-encode: base64 of the
   98 bytes into a 133-byte buffer; `free(out)`.
6. The outer program wraps that buffer with `NewStringUTF` and
   stores it into the call's return slot.

`base` is the nested stub's fifth argument (`FUN_0012b15c`
param 5, args struct `+0x20`), which the outer program loads
from a frame cell fed by its entry-table loop. In the emulator
that cell renders as `1` (and `base+32` as `33`) — the
emulator's loop modelling (NEON-gather branch immediates in
op20/op55) does not execute the loop, so the cell keeps an
earlier counter value. The `[key ‖ IV]` layout is the only
reading consistent with both call sites: the expansion reads
exactly 32 bytes at `base` for 256 bits, and the driver
`memcpy`s exactly 16 bytes from `base + 32`. This is the one
place where the port relies on a structural reading rather than
a traced value; it is flagged in `feature224.rs` and the README.

## 3. Outer composition (model-emulator trace, 438 steps)

* arg = `Object[]`: `[0]` String → C string (`FUN_00117998`),
  `[1]` `byte[]` → `GetArrayLength` + C copy (`FUN_00117b34`).
* Raw syscall `402` via trampoline ELF `0x3DE58` into a stack
  buffer; Java callback `njss(0, null)` (`FUN_00135a9c`) → C
  string + `strlen`; integrity bitmask (`FUN_00135c40`);
  seed = `FUN_00135d40(0)` = `0xaea90da43358e0f0` (matches the
  Rust/Python `seed_mix_0` over the secret at ELF `0xFE58`:
  `ac631d3ac99556c3, e4d1361756596399, 5cac8d7455697465,
  474b8d9999b13a1d`).
* `h1 = FUN_00135dc0(input_str, strlen, seed)`,
  `h2 = FUN_00135dc0(byte_buf, len, seed)` — the hash is the
  wyhash variant transcribed in `vm_emu.py::hash_35dc0`; the
  Rust port reproduces the emulator's traced values exactly
  (`h1("feature-hash-seed") = 0x3cfae408f8736d6f`,
  `hash("") = 0xd0cdba877ac446a9`).
* Work buffer (81 bytes, `memset` 0): `wb[1..9] = h1` LE,
  `wb[9..17] = h2` LE, `wb[17..21] = bitmask` as `u32` LE
  (the three `memcpy`s in the trace, from the frame cells
  holding those values). Bytes 21..81 are zero in the trace;
  the entry-table loop that runs before the nested call makes
  no trace-observable writes to the work buffer, but because
  the emulator does not execute that loop faithfully, a
  device-only contribution to bytes 21..81 cannot be excluded
  — see §4.

### The byte[] hash length

The emulator's second hash call reads length **0** even though
`GetArrayLength` returned 4 for the traced `byte[4]`. The
length reaches the hash descriptor through a chain of frame
cells; the emulator's reading is treated as a reused-descriptor
artefact and the port hashes the payload at its true length
(the `GetArrayLength` result). This is a deliberate, documented
deviation from the emulator trace — the one place where the
port follows the program's evident intent over the model. If a
future device trace shows the native code really does hash
zero bytes, `work_buffer_224` is the single place to change.

## 4. What remains device-supplied / uncertain (precisely)

1. `njss(0, null)`'s return value and the syscall-402 buffer
   contents exist only on a device. In the traced prefix they
   do not flow into work-buffer bytes 0..21; any influence runs
   through the entry-table loop (§2/§3), which the emulator
   does not execute faithfully.
2. The key/IV base pointer's *value* (which entry-table entry
   the outer program selects) is likewise loop-determined; the
   `[key ‖ IV]` *layout* is disassembly-proven (§2).
3. Work-buffer bytes 21..81: zero in the trace; a loop-carried
   contribution cannot be excluded (see 1).
4. The byte[] hash length (§3): port uses the true length;
   emulator reads 0.
5. The emulator's integrity-bitmask model returns `0xFFFF` on
   the bare image because it reads the slot table unaligned;
   the port reuses opcode 154's recovered helper
   (`integrity_bitmask_154`), whose clean-image value is 0.
   The 224 call site uses the same native helper
   (`FUN_00135c40`), so the helper's semantics — not the
   emulator's slot-read modelling — govern.

## 5. Oracle provenance for the Rust test vectors

The vectors in `feature224::tests` were generated by
`notes/oracle224.py` (kept alongside this file), **not** by the
VM emulator — the emulator models `FUN_0012a380`/`FUN_0012ae68`
as identity and cannot execute the cipher. The Python oracle
is validated three ways: (a) FIPS-197 / SP 800-38A
known-answer tests for the cipher (§1d); (b) its wyhash
matches the emulator's traced seed and hash values (§3);
(c) its key expansion is written in the disassembly's BE-word
form and cross-checked line-by-line against §1a.

## 6. CI corroboration (final-closure wave, 2026-12-02)

Per the user's method ruling, the transcription above was
re-verified against targeted REA/Ghidra decompiles produced on
GitHub Actions — snaptube-re-ci run **46840882691** (SUCCESS,
all matrix jobs), artifact `re-libnms`, files
`decompile-12a380.json` and `decompile-12ae68.json`:

- `FUN_0012a380`: the CI pseudocode shows the same three-way
  key-size dispatch verbatim — `param_3 == 0x80` → Nk 4, total
  `0x2c` (44 words); `== 0x100` → Nk 8, total `0x3c` (60), with
  the 256-only flag byte set; `== 0xc0` → Nk 6, total `0x34`
  (52) — the byte-swap (`rev`) initial load, RotWord as
  `x >> 0x18 | x << 8` into `FUN_0012a324` (SubWord), Rcon XOR
  from `DAT_0010e750[(i-1)/Nk]`, and the `Nk==8 && i%Nk==4`
  SubWord-only branch gated on that flag. No discrepancies.
- `FUN_0012ae68` (Ghidra: `UndefinedFunction_0012ae68`): the CI
  pseudocode confirms the CBC driver independently of the
  Capstone transcription — the `(len & 0xf) == 0` gate, the
  16-byte IV copy from the last parameter, and the per-block
  XOR against the chain buffer before encryption. No
  discrepancies.

The targeted decompiles for the whole cipher cluster
(12a324/12a4f4/12a5c8/12a754/12a97c), the pad helper (12b0d4)
and the wyhash seed function (135d40) are in the same artifact.

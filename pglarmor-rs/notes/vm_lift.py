#!/usr/bin/env python3
"""VM bytecode lifter for libpglarmor.so cypher-4 programs.

Recovered 2026-12-02 (Workstream 2) from Ghidra decompilations of the 31
leaf handlers used by the six VM programs. See README section 4c.

ISA summary:
  word = 32-bit; primary opcode = word & 0x3F, dispatched via the handler
  table at ELF 0x13B18 (entry = stored - 0x3C4AE, stored = .rela.dyn addend).
  op 17 -> second-level dispatch via table 0x13D18, sub-op = (word>>6)&0x3F
  op 4  -> second-level dispatch via table 0x13F60, sub-op = (word>>6)&0x3F
  Register file: 32 x u64 slots in the VM frame.
    r0 = 0, r4 = &args{in,len,out,ver}, r5 = pool A ptr, r6 = pool B ptr,
    r7 = 0x4454 (native-call thunk), r29 = VM scratch base, r31 = stub LR
  Operand fields and the 16-bit immediates are bit-gathered per opcode;
  the gather maps below are transcribed from the handler decompilations
  (evidence: ghidra decompile dumps, session notes).
"""
import struct, sys

SO = '/home/hatch/workspace/snaptube-re/apk/lib/arm64-v8a/libpglarmor.so'
data = open(SO, 'rb').read()

relas = {}
for off in range(0x630, 0x630 + 0x1920, 24):
    r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, off)
    relas[r_offset] = r_addend

def stored(v):
    if v in relas:
        return relas[v]
    return struct.unpack_from('<Q', data, v - 0x4000)[0]

def table(base, n):
    return [stored(base + 8 * i) - 0x3C4AE for i in range(n)]

MAIN = table(0x13B18, 64)
T17 = table(0x13D18, 64)
T4 = table(0x13F60, 64)

# ---- register field formulas (from handler decompilations) ----
def Fa(w): return ((w >> 0x1b) & 0x10) | ((w >> 0x11) & 0xf)
def Fb(w): return ((w >> 0xc) & 0x10) | ((w >> 0x1b) & 0xf)
def Fc(w): return ((w >> 0x1b) & 0x10) | ((w >> 0xc) & 0xf)
def Fd(w): return ((w >> 7) & 0x10) | ((w >> 0x1b) & 0xf)
def Fe(w): return ((w >> 0x1b) & 0x10) | ((w >> 0x16) & 0xf)
def Ff(w): return ((w >> 0x11) & 0x10) | ((w >> 0xc) & 0xf)
def Fg(w): return ((w >> 0x1b) & 0x10) | ((w >> 7) & 0xf)
def Fh(w): return ((w >> 2) & 0x10) | ((w >> 0x16) & 0xf)
def Fi(w): return ((w >> 2) & 0x10) | ((w >> 0x11) & 0xf)
def Fj(w): return ((w >> 0x11) & 0x10) | ((w >> 0x1b) & 0xf)
def Fk(w): return (w >> 7) & 0x1f
def Fl(w): return (w >> 0xc) & 0x1f
def Fm(w): return (w >> 0x11) & 0x1f
def Fn(w): return (w >> 0x16) & 0x1f
def Fo(w): return (w >> 0x1b) & 0x1f
def Fq(w): return ((w >> 0x16) & 0x10) | ((w >> 0xc) & 0xf)
def Fr(w): return ((w >> 0xc) & 0x10) | ((w >> 7) & 0xf)
def Fs(w): return ((w >> 2) & 0x10) | ((w >> 0x1b) & 0xf)

# ---- immediate gather maps: {word_bit: imm_bit} ----
def gather(w, m):
    v = 0
    for wb, ib in m.items():
        if (w >> wb) & 1:
            v |= 1 << ib
    return v

def rng(a, b, base):
    return {a + i: base + i for i in range(b - a + 1)}

IMM0  = {**rng(16, 20, 0), **rng(26, 30, 5), **rng(6, 11, 10)}                       # op0
IMM1  = {**rng(16, 25, 0), **rng(6, 10, 10), 26: 15}                                 # op1, op59
IMM3  = {**rng(16, 20, 0), **rng(6, 10, 5), **rng(21, 25, 10), 11: 15}                # op3
IMM22 = {**rng(16, 20, 0), **rng(6, 10, 5), **rng(26, 30, 10), 11: 15}                # op22
IMM15 = {**rng(11, 15, 0), **rng(21, 25, 5), **rng(6, 10, 10), 26: 15}                # op15
IMM16 = {**rng(21, 30, 0), **rng(11, 15, 10), 6: 15}                                 # op16
IMM24 = {**rng(16, 20, 0), **rng(11, 15, 5), **rng(26, 30, 10), 21: 15}               # op24
IMM26 = {**rng(26, 30, 0), **rng(11, 15, 5), **rng(21, 25, 10), 6: 15}                # op26, op33
IMM40 = {**rng(21, 25, 0), **rng(16, 20, 5), **rng(11, 15, 10), 26: 15}               # op40
IMM45 = {**rng(6, 10, 0), **rng(26, 30, 5), **rng(21, 25, 10), 11: 15}                # op45
IMM48 = {**rng(21, 25, 0), **rng(11, 15, 5), **rng(26, 30, 10), 16: 15}               # op48
IMM52 = {**rng(11, 20, 0), **rng(6, 10, 10), 26: 15}                                  # op52
IMM53 = {**rng(16, 20, 0), **rng(26, 30, 5), **rng(21, 25, 10), 6: 15}                # op53
IMM26J = {**rng(16, 20, 0), **rng(11, 15, 5), **rng(26, 30, 10), **rng(6, 10, 15),
          **rng(21, 25, 20), 31: 25}                                                 # op13

def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def sx16(w, m):
    return sx(gather(w, m), 16)

# ---- handler semantics: handler_addr -> (mnemonic, decode fn) ----
def D(h, w):
    """Return assembly text for word w executed by handler h."""
    if h == 0xb964:  return f"ld32s  r{Ff(w)}, [r{Fe(w)} + {sx16(w, IMM0)}]   ; + side-store *r31ptr"
    if h == 0xc43c:  return f"ld32s  r{Fd(w)}, [r{Fc(w)} + {sx16(w, IMM1)}]"
    if h == 0xe088:  return f"st16   [r{Fo(w)} + {sx16(w, IMM3)}], r{Fq(w)}"
    if h == 0xa420:  return f"jmp    -> word {gather(w, IMM26J)}"
    if h == 0x9868:  return f"add64  r{Fb(w)}, r{Fa(w)}, {sx16(w, IMM15)}"
    if h == 0xde9c:  return f"st8    [r{Fa(w)} + {sx16(w, IMM16)}], r{Fr(w)}"
    if h == 0xaf1c:  return f"bne    r{Fe(w)}, r{Fj(w)}, skip {sx16(w, IMM0)}?  ; NEON-gather imm TBD"
    if h == 0xcff4:  return f"st32   [r{Fe(w)} + {sx16(w, IMM22)}], r{Ff(w)}"
    if h == 0xb890:  return f"ld64   r{Fh(w)}, [r{Fg(w)} + {sx16(w, IMM24)}]"
    if h == 0xcf1c:  return f"st64   [r{Fa(w)} + {sx16(w, IMM26)}], r{Fr(w)}"
    if h == 0x9e00:  return f"sltu   r{Fk(w)}, r{Fc(w)}, {sx16(w, IMM26)}   ; unsigned vs sext imm"
    if h == 0xc630:  return f"ld8z   r{Fs(w)}, [r{Fg(w)} + {sx16(w, IMM40)}]"
    if h == 0xacb8:  return f"beq    r{Fa(w)}, r{Fl(w)}, skip {sx16(w, IMM45)}"
    if h == 0xa278:  return f"or64i  r{Fi(w)}, r{Fg(w)}, 0x{gather(w, IMM48):04x}"
    if h == 0xa0c8:  return f"ldhi   r{Fj(w)}, 0x{gather(w, IMM52):04x}   ; = sext32(imm<<16)"
    if h == 0x9ff8:  return f"and32i r{Fk(w)}, r{Fc(w)}, 0x{gather(w, IMM53):04x}"
    if h == 0x9d1c:  return f"slts   r{Fk(w)}, r{Fc(w)}, imm?  ; NEON-gather imm TBD"
    if h == 0x9c6c:  return f"add32  r{Fd(w)}, r{Fc(w)}, {sx16(w, IMM1)}"
    if h == 0x535c:  return f"asr32  r{Fl(w)}, r{Fn(w)}, {Fm(w)}"
    if h == 0x52e8:  return f"shl32  r{Fo(w)}, r{Fl(w)}, {Fm(w)}"
    if h == 0x4ff0:  return f"shr/ror32 dual (bit27={Fo(w)&1}) dst={Fo(w)} a={Fn(w)} b={Fl(w)} c={Fm(w)}"
    if h == 0x67d8:  return f"and64  r{Fo(w)}, r{Fn(w)}, r{Fl(w)}"
    if h == 0x5624:  return f"add64  r{Fo(w)}, r{Fn(w)}, r{Fm(w)}"
    if h == 0x57f4:  return f"sub64  r{Fo(w)}, r{Fl(w)}, r{Fm(w)}"
    if h == 0x6c40:  return f"jmpreg r{Fn(w)}   ; escape: ==0x4454 native-call, ==LR exit"
    if h == 0x6600:  return f"sltu   r{Fo(w)}, r{Fl(w)}, r{Fn(w)}"
    if h == 0x6844:  return f"or64   r{Fo(w)}, r{Fn(w)}, r{Fl(w)}"
    if h == 0x5cf0:  return f"sub32  r{Fo(w)}, r{Fm(w)}, r{Fl(w)}"
    if h == 0x6b74:  return f"jalr   r{Fl(w)} <- ret, target r{Fo(w)}  ; escape as jmpreg"
    if h == 0x59d4:  return f"add32  r{Fm(w)}, r{Fo(w)}, r{Fl(w)}"
    if h == 0x85a0:  return f"bfx    r{Fo(w)}, r{Fn(w)}, lsb {Fm(w)}, width {Fl(w)+1}"
    if h == 0xe51c:  return "halt/return"
    return f"?? handler {h:#x}"

def decode_program(base, n, name):
    print(f"===== {name}: {n} words @ {base:#x}")
    for i in range(n):
        w = struct.unpack_from('<I', data, base + 4 * i)[0]
        op = w & 0x3f
        if op == 17:
            h = T17[(w >> 6) & 0x3f]
            tag = f"op17.{(w >> 6) & 0x3f}"
        elif op == 4:
            h = T4[(w >> 6) & 0x3f]
            tag = f"op4.{(w >> 6) & 0x3f}"
        else:
            h = MAIN[op]
            tag = f"op{op}"
        print(f"{i:4d}  {w:08x}  [{tag:8s} @{h:#06x}]  {D(h, w)}")

if __name__ == '__main__':
    which = sys.argv[1] if len(sys.argv) > 1 else 'all'
    progs = {'encrypt': (0x21A0, 272), 'decrypt': (0x25E0, 234),
             'mod2_a': (0x29E0, 40), 'mod2_b': (0x2A80, 36),
             'mod2_c': (0x2B10, 24), 'seg': (0x29B0, 12)}
    for name, (b, n) in progs.items():
        if which in ('all', name):
            decode_program(b, n, name)

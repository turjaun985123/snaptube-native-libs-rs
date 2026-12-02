#!/usr/bin/env python3
"""VM bytecode lifter for libnms.so opcode 224 (the FUN_0012b4f4 VM).

Recovered 2026-12-02 by adapting the pglarmor lifter
(~/workspace/snaptube-libs/pglarmor-rs/notes/vm_lift.py) to this binary.

The nms VM is the SAME compiled VM template as pglarmor's:
  * dispatch: opcode = word & 0x3F, handler = table[op] - 0x3C4AE, the
    table entries being R_AARCH64_RELATIVE addends in .rela.dyn;
  * two-level dispatch: op 17 via the table at ELF 0x4B538 (cell
    0x510C8), op 4 via the table at ELF 0x4B738 (cell 0x510D0);
  * main table at ELF 0x4B338 (cell 0x510C0).
Proof of identical opcode assignment: the shared halt-handler index
set of the main table is [5,7,10,12,21,25,30,32,37,41,42,44,50,51,56,
58,60] in BOTH binaries, and the T17 shared-handler index set is
[2,4,5,8,15,21,22,24,27,28,31,35,40,55,59,61,62,63] in both. Leaf
handlers used by this program were additionally verified one by one
against the nms Capstone disassembly (field formulas + immediate
gather maps); the handful pglarmor never transcribed (MAIN 19/43/49,
T17 23/29/38/47/52/53) were transcribed from the nms handlers.

Frame layout (interpreter FUN_0012b4f4, ELF 0x2B4F4; stub
FUN_001359fc passes F = its sp+0x730 as continuation stack):
  register file = 32 x u64 at (F-0x130) & ~15; r2 = bytecode PC
  (a pointer), r7 = args {env, arg, result}, r8 = pool A (ELF
  0x4C1F0), r9 = pool B (ELF 0x4C220), r10 = continuation[0]
  (ELF 0x3DE18, the native-call trampoline).
  jmpreg/jalr target == continuation[2] (the stub's LR) = VM return;
  target == continuation[0] = native-call escape: the trampoline at
  0x3DE18 is `mov x2,x0; mov x0,x1; br x2`, called with x0 = r7,
  x1 = r8, i.e. it calls r7(r8).
"""
import struct

SO = '/home/hatch/workspace/snaptube-re/apk/lib/arm64-v8a/libnms.so'
data = open(SO, 'rb').read()

# ---- ELF sections / relocations ----
_e_shoff, = struct.unpack_from('<Q', data, 0x28)
_e_shentsize, _e_shnum, _e_shstrndx = struct.unpack_from('<HHH', data, 0x3a)
_secs = []
for _i in range(_e_shnum):
    _secs.append(struct.unpack_from('<IIQQQQIIQQ', data, _e_shoff + _i * _e_shentsize))
_shstr = _secs[_e_shstrndx]


def _secname(s):
    end = data.find(b'\0', _shstr[4] + s[0])
    return data[_shstr[4] + s[0]:end].decode()


relas = {}
for _s in _secs:
    if _secname(_s) in ('.rela.dyn', '.rela.plt'):
        for _off in range(_s[4], _s[4] + _s[5], 24):
            _ro, _ri, _ra = struct.unpack_from('<QQq', data, _off)
            relas[_ro] = _ra


def v2o(v):
    for s in _secs:
        if s[1] != 8 and s[3] <= v < s[3] + s[5]:
            return s[4] + (v - s[3])
    return None


def stored(v):
    if v in relas:
        return relas[v]
    return struct.unpack_from('<Q', data, v2o(v))[0]


def table(base, n):
    return [stored(base + 8 * i) - 0x3C4AE for i in range(n)]


MAIN = table(0x4B338, 64)
T17 = table(0x4B538, 64)
T4 = table(0x4B738, 64)
HALT = 0x355A8          # main-table shared handler: VM epilogue/return
T17_HALT = 0x2EE04      # T17-table shared handler (= pglarmor's 0x7D78)

# ---- register field formulas (identical to pglarmor's) ----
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


def gather(w, m):
    v = 0
    for wb, ib in m.items():
        if (w >> wb) & 1:
            v |= 1 << ib
    return v


def rng(a, b, base):
    return {a + i: base + i for i in range(b - a + 1)}


IMM0 = {**rng(16, 20, 0), **rng(26, 30, 5), **rng(6, 11, 10)}
IMM1 = {**rng(16, 25, 0), **rng(6, 10, 10), 26: 15}
IMM3 = {**rng(16, 20, 0), **rng(6, 10, 5), **rng(21, 25, 10), 11: 15}
IMM16 = {**rng(21, 30, 0), **rng(11, 15, 10), 6: 15}
IMM22 = {**rng(16, 20, 0), **rng(6, 10, 5), **rng(26, 30, 10), 11: 15}
IMM15 = {**rng(11, 15, 0), **rng(21, 25, 5), **rng(6, 10, 10), 26: 15}
IMM24 = {**rng(16, 20, 0), **rng(11, 15, 5), **rng(26, 30, 10), 21: 15}
IMM26 = {**rng(26, 30, 0), **rng(11, 15, 5), **rng(21, 25, 10), 6: 15}
IMM40 = {**rng(21, 25, 0), **rng(16, 20, 5), **rng(11, 15, 10), 26: 15}
IMM45 = {**rng(6, 10, 0), **rng(26, 30, 5), **rng(21, 25, 10), 11: 15}
IMM48 = {**rng(21, 25, 0), **rng(11, 15, 5), **rng(26, 30, 10), 16: 15}
IMM52 = {**rng(11, 20, 0), **rng(6, 10, 10), 26: 15}
IMM26J = {**rng(16, 20, 0), **rng(11, 15, 5), **rng(26, 30, 10), **rng(6, 10, 15),
          **rng(21, 25, 20), 31: 25}
# nms-only: op43 (bgt) immediate, transcribed from handler 0x31B04
IMM43 = {**rng(16, 20, 0), **rng(6, 10, 5), **rng(21, 25, 10), 11: 15}


def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def sx16(w, m):
    return sx(gather(w, m), 16)


# ---- NEON-gather immediates (MAIN op19 / op20 / op55) ----
# These handlers gather their 16-bit immediate with a NEON bit
# permutation: dup the word, ushl each 32-bit lane by a per-handler
# table (at 0xE480 / 0xE4A8 / 0xE498), then uzp1/zip1/ext/and/orr
# against the constant tables at 0xE1B0 and 0xE1C0. The sequence is
# bit-linear, so the map is recovered by simulating it on the 32
# one-hot basis words (see neon_gather_map). The handlers differ
# only in the ushl table and in the scalar side terms OR-ed in at
# the end (from the ushl lane-0 result and from the raw word).
def _neon_combine(w, shift_table_addr):
    """Simulate the shared NEON gather skeleton; return (res, s0)
    where res is the vector-combine result read from lane 1 and s0
    is the ushl lane-0 result."""
    def lanes(v):
        return [struct.unpack_from('<I', v, 4 * i)[0] for i in range(4)]

    def pack(ls):
        return b''.join(struct.pack('<I', x & 0xFFFFFFFF) for x in ls)

    tbl = data[shift_table_addr:shift_table_addr + 8]
    shifts = [struct.unpack_from('<i', tbl, 4 * i)[0] & 0xFF for i in range(2)]
    shifts = [s - 256 if s >= 128 else s for s in shifts]
    v0 = pack([w, w, 0, 0])
    l0 = (w << shifts[0]) & 0xFFFFFFFF if shifts[0] >= 0 else w >> (-shifts[0])
    l1 = (w << shifts[1]) & 0xFFFFFFFF if shifts[1] >= 0 else w >> (-shifts[1])
    v0 = pack([l0, l1, 0, 0])
    a = lanes(v0)
    v1 = pack([a[0], a[2], a[0], a[2]])            # uzp1 v0,v0
    v4 = pack([a[0]] * 4)                          # dup v0.s[0]
    v2 = pack([a[0], a[0], a[1], a[1]])            # zip1 v0,v0
    q3 = data[0xE1B0:0xE1B0 + 16]
    v3 = bytes(x & y for x, y in zip(v4, q3))      # and v3, v4, q3
    s0 = a[0]
    v1 = (v1 + v0)[8:24]                           # ext v1, v0, #8
    q2 = data[0xE1C0:0xE1C0 + 16]
    v1 = bytes(x & y for x, y in zip(v1, q2))      # and v1, q2
    v1 = bytes(x | y for x, y in zip(v1, v3))      # orr v1, v3
    v2 = (v1 + v1)[8:24]                           # ext v1, v1, #8
    lo = bytes(x | y for x, y in zip(v1[:8], v2[:8]))  # orr v1.8b, v2.8b
    res = struct.unpack_from('<I', lo, 4)[0]       # mov w, v1.s[1]
    return res, s0


_NEON_CACHE = {}


def neon_imm(w, kind):
    """Full 16-bit immediate for a NEON-gather handler word.
    kind: 'op19' | 'op20' | 'op55'."""
    if kind not in _NEON_CACHE:
        tbl = {'op19': 0xE480, 'op20': 0xE4A8, 'op55': 0xE498}[kind]
        m = {}
        for b in range(32):
            res, s0 = _neon_combine(1 << b, tbl)
            if kind == 'op19':
                v = res | (s0 & 0xF000)
            elif kind == 'op20':
                v = res | (s0 & 0x7000) | (((1 << b) << 4) & 0x8000)
            else:
                v = res | (s0 & 0x7000) | (((1 << b) << 9) & 0x8000)
            for ib in range(16):
                if (v >> ib) & 1:
                    m.setdefault(ib, []).append(b)
        _NEON_CACHE[kind] = m
    m = _NEON_CACHE[kind]
    v = 0
    for ib, srcs in m.items():
        if any((w >> b) & 1 for b in srcs):
            v |= 1 << ib
    return v


def neon_imm_sx(w, kind):
    return sx(neon_imm(w, kind), 16)


# ---- disassembly text (for the program listing) ----
def D(op, sub, w):
    """Assembly text for word w with primary opcode op (sub = the
    second-level index when op is 17 or 4, else None)."""
    if sub is not None:
        h = (T17 if op == 17 else T4)[sub]
        if h == T17_HALT:
            return "halt/return (T17 shared)"
        if op == 17:
            if sub == 3:  return f"shl32  r{Fo(w)}, r{Fn(w)}, {Fm(w)}"
            if sub == 14: return f"add64  r{Fo(w)}, r{Fn(w)}, r{Fm(w)}"
            if sub == 16: return f"sub64  r{Fo(w)}, r{Fl(w)}, r{Fm(w)}"
            if sub == 23: return f"shl64  r{Fo(w)}, r{Fn(w)}, {Fm(w)}"
            if sub == 29: return f"xor64  r{Fl(w)}, r{Fn(w)}, r{Fo(w)}"
            if sub == 30: return f"jmpreg r{Fn(w)}"
            if sub == 38: return f"shr64hi/ror64 dual (bit27={Fo(w)&1}) dst=r{Fl(w)} a=r{Fm(w)} b=r{Fn(w)}"
            if sub == 44: return f"or64   r{Fo(w)}, r{Fn(w)}, r{Fl(w)}"
            if sub == 47: return f"asr64  r{Fl(w)}, r{Fm(w)}, {Fn(w)}"
            if sub == 50: return f"jalr   r{Fl(w)} <- ret, target r{Fn(w)}"
            if sub == 52: return f"ldcell r{Fn(w)}, *(F-0x10)"
            if sub == 53: return f"mul64  r{Fo(w)} = hi(r{Fm(w)} * r{Fl(w)}), lo -> *(F-0x18)"
        return f"?? T{op} sub{sub} handler {h:#x}"
    h = MAIN[op]
    if h == HALT:
        return "halt/return"
    if op == 0:  return f"ld32s  r{Ff(w)}, [r{Fe(w)} + {sx16(w, IMM0)}]"
    if op == 1:  return f"ld32s  r{Fd(w)}, [r{Fc(w)} + {sx16(w, IMM1)}]"
    if op == 13: return f"jmp    -> word {gather(w, IMM26J)}"
    if op == 15: return f"add64  r{Fb(w)}, r{Fa(w)}, {sx16(w, IMM15)}"
    if op == 16: return f"st8    [r{Fa(w)} + {sx16(w, IMM16)}], r{Fr(w)}"
    if op == 19: return f"st64u  [r{Fe(w)} + {neon_imm_sx(w, 'op19')}], r{Fm(w)}"
    if op == 20: return f"bne    r{Fe(w)}, r{Fj(w)}, skip {neon_imm_sx(w, 'op20')}"
    if op == 22: return f"st32   [r{Fe(w)} + {sx16(w, IMM22)}], r{Ff(w)}"
    if op == 24: return f"ld64   r{Fh(w)}, [r{Fg(w)} + {sx16(w, IMM24)}]"
    if op == 26: return f"st64   [r{Fa(w)} + {sx16(w, IMM26)}], r{Fr(w)}"
    if op == 40: return f"ld8z   r{Fs(w)}, [r{Fg(w)} + {sx16(w, IMM40)}]"
    if op == 43: return f"bgt    r{Fc(w)}, skip {sx16(w, IMM43)}"
    if op == 45: return f"beq    r{Fa(w)}, r{Fl(w)}, skip {sx16(w, IMM45)}"
    if op == 48: return f"or64i  r{Fi(w)}, r{Fg(w)}, 0x{gather(w, IMM48):04x}"
    if op == 49: return f"ld64u  r{Fd(w)}, [r{Fc(w)} + {sx16(w, IMM24)}]"
    if op == 52: return f"ldhi   r{Fj(w)}, 0x{gather(w, IMM52):04x}"
    if op == 55: return f"slts   r{Fk(w)}, r{Fc(w)}, {neon_imm_sx(w, 'op55')}"
    if op == 59: return f"add32  r{Fd(w)}, r{Fc(w)}, {sx16(w, IMM1)}"
    return f"?? op{op} handler {h:#x}"


def decode_program(base, n, name):
    print(f"===== {name}: {n} words @ {base:#x}")
    for i in range(n):
        w = struct.unpack_from('<I', data, base + 4 * i)[0]
        op = w & 0x3f
        if op == 17:
            sub = (w >> 6) & 0x3f
            tag = f"op17.{sub}"
        elif op == 4:
            sub = (w >> 6) & 0x3f
            tag = f"op4.{sub}"
        else:
            sub = None
            tag = f"op{op}"
        print(f"{i:4d}  {w:08x}  [{tag:8s}]  {D(op, sub, w)}")


if __name__ == '__main__':
    import sys
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    decode_program(0x10410, n, 'opcode 224 program')

#!/usr/bin/env python3
"""VM emulator for libpglarmor.so cypher-4 programs (Workstream 2).

Executes the VM bytecode programs (encrypt @0x21A0, decrypt @0x25E0, and the
second-module programs) against a sparse memory model of the .so image
(load base 0), with Python models of the recovered native helpers.
Traces every native call so the bc() composition can be read off the trace.
"""
import struct, sys
from vm_lift import (MAIN, T17, T4, Fa, Fb, Fc, Fd, Fe, Ff, Fg, Fh, Fi, Fj,
                     Fk, Fl, Fm, Fn, Fo, Fq, Fr, Fs, gather, sx,
                     IMM0, IMM1, IMM3, IMM22, IMM15, IMM16, IMM24, IMM26, IMM40,
                     IMM45, IMM48, IMM52, IMM53, IMM26J)

SO = '/home/hatch/workspace/snaptube-re/apk/lib/arm64-v8a/libpglarmor.so'
raw = open(SO, 'rb').read()

M64 = (1 << 64) - 1

def sx16(w, m):
    return sx(gather(w, m), 16)

def sext32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v

def u32(v): return v & 0xFFFFFFFF
def s32(v): return sext32(v)

# ---------------------------------------------------------------- memory
class Mem:
    def __init__(self):
        self.pages = {}
    def _page(self, a):
        p = a >> 16
        if p not in self.pages:
            self.pages[p] = bytearray(1 << 16)
        return self.pages[p]
    def rb(self, a):
        return self._page(a)[a & 0xFFFF]
    def wb(self, a, v):
        self._page(a)[a & 0xFFFF] = v & 0xFF
    def read(self, a, n):
        return bytes(self.rb(a + i) for i in range(n))
    def write(self, a, bs):
        for i, b in enumerate(bs):
            self.wb(a + i, b)
    def r16(self, a): return struct.unpack('<H', self.read(a, 2))[0]
    def r32(self, a): return struct.unpack('<I', self.read(a, 4))[0]
    def r64(self, a): return struct.unpack('<Q', self.read(a, 8))[0]
    def w16(self, a, v): self.write(a, struct.pack('<H', v & 0xFFFF))
    def w32(self, a, v): self.write(a, struct.pack('<I', v & 0xFFFFFFFF))
    def w64(self, a, v): self.write(a, struct.pack('<Q', v & M64))

PLT_BY_NAME = {}
def _dynstr(off):
    end = raw.find(b'\x00', 0x540 + off)
    return raw[0x540 + off:end].decode()

def _build_plt_map():
    # rela.plt entries in order map to PLT stubs at 0xF920 + 0x10*i
    for i, off in enumerate(range(0x1F50, 0x1F50 + 0x120, 24)):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', raw, off)
        sym = r_info >> 32
        st_name = struct.unpack_from('<I', raw, 0x2F8 + 24 * sym)[0]
        PLT_BY_NAME[_dynstr(st_name)] = 0xF920 + 0x10 * i
_build_plt_map()
PLT_BY_NAME.setdefault('calloc', 0xF9E0)  # data-only reference: no PLT stub; synthetic addr
PLT_NAME = {v: k for k, v in PLT_BY_NAME.items()}

def load_image(mem):
    # section vaddr->fileoff: identity below 0x139e0; .data.rel.ro -0x4000; .data -0x8000
    for vaddr, off, size in [(0x2070, 0x2070, 0xC0B), (0x32E4, 0x32E4, 0xC610),
                             (0x139E0, 0xF9E0, 0x700), (0x18330, 0x10330, 0x158)]:
        mem.write(vaddr, raw[off:off + size])
    # relocations: RELATIVE stored = addend (base 0); ABS64 = PLT addr of symbol
    for off in range(0x630, 0x630 + 0x1920, 24):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', raw, off)
        typ = r_info & 0xffffffff
        sym = r_info >> 32
        if typ == 257 and sym:
            st_name = struct.unpack_from('<I', raw, 0x2F8 + 24 * sym)[0]
            mem.w64(r_offset, PLT_BY_NAME[_dynstr(st_name)])
        else:
            mem.w64(r_offset, r_addend & M64)

# ---------------------------------------------------------------- AES (for 0xEE88/0xF0F4/0xF680 models)
SBOX = list(raw[0x2B70:0x2B70 + 256])
# Native key expansion (0xEEBC) indexes the table at 0x2C70 as table[i>>2] for
# word i>=4, i.e. the first Rcon byte used is at 0x2C71 (table[0]=0x8D is never
# read). The cipher is standard AES (verified: model matches FIPS-197 at Nr=10).
RCON = list(raw[0x2C71:0x2C71 + 16])

def aes_key_expand(key, nk, nr):
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[t[1]] ^ RCON[i // nk - 1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return w

def aes_encrypt_block(rk, nr, block):
    s = [[block[4 * c + r] for c in range(4)] for r in range(4)]
    def addr(rnd):
        for c in range(4):
            for r in range(4):
                s[r][c] ^= rk[4 * rnd + c][r]
    def sub():
        for r in range(4):
            for c in range(4):
                s[r][c] = SBOX[s[r][c]]
    def shift():
        for r in range(1, 4):
            row = [s[r][(c + r) % 4] for c in range(4)]
            for c in range(4):
                s[r][c] = row[c]
    def gm(a, b):
        p = 0
        for _ in range(8):
            if b & 1: p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi: a ^= 0x1B
            b >>= 1
        return p
    def mix():
        for c in range(4):
            col = [s[r][c] for r in range(4)]
            s[0][c] = gm(col[0], 2) ^ gm(col[1], 3) ^ col[2] ^ col[3]
            s[1][c] = col[0] ^ gm(col[1], 2) ^ gm(col[2], 3) ^ col[3]
            s[2][c] = col[0] ^ col[1] ^ gm(col[2], 2) ^ gm(col[3], 3)
            s[3][c] = gm(col[0], 3) ^ col[1] ^ col[2] ^ gm(col[3], 2)
    addr(0)
    for rnd in range(1, nr):
        sub(); shift(); mix(); addr(rnd)
    sub(); shift(); addr(nr)
    return bytes(s[r][c] for c in range(4) for r in range(4))

# ---------------------------------------------------------------- TEA-variant (0x4068) + core 0x3720
TEA_DELTA = 0x9E3779B9
def tea_encrypt_block(k, v0, v1, rounds):
    s = 0
    for _ in range(rounds):
        s = (s + TEA_DELTA) & 0xFFFFFFFF
        v0 = (v0 + (((((v1 << 4) & 0xFFFFFFFF) ^ (v1 >> 5)) + v1) ^ (s + k[s & 3]))) & 0xFFFFFFFF
        v1 = (v1 + (((((v0 << 4) & 0xFFFFFFFF) ^ (v0 >> 5)) + v0) ^ (s + k[(s >> 11) & 3]))) & 0xFFFFFFFF
    return v0, v1

class Rng:
    """Deterministic stand-ins for urandom/time/rand (trace-only fidelity)."""
    def __init__(self):
        self.urandom_counter = 0
        self.seed = 0
        self.state = 0
    def urandom(self, n):
        out = bytes(((self.urandom_counter + i) * 37 + 11) & 0xFF for i in range(n))
        self.urandom_counter += n
        return out
    def srand(self, seed):
        self.seed = seed
        self.state = seed & 0xFFFFFFFF
    def rand(self):
        # bionic rand() is random()-family; exact values do not affect composition.
        self.state = (self.state * 1103515245 + 12345) & 0x7FFFFFFF
        return self.state

# ---------------------------------------------------------------- VM
STACK_BASE = 0x10000000
HEAP_BASE = 0x20000000
EXIT_ADDR = 0xDEAD0000
TRACE = []

class VM:
    def __init__(self, mem):
        self.mem = mem
        self.heap_next = HEAP_BASE
        self.rng = Rng()
        self.depth = 0

    def calloc(self, n, sz=1):
        a = self.heap_next
        self.heap_next += (n * sz + 15) & ~15
        return a

    # ---------------- native models ----------------
    def native_call(self, fn, args, desc_addr=None):
        m = self.mem
        if fn in PLT_NAME:
            pname = PLT_NAME[fn]
            TRACE.append(f"  NATIVE libc {pname}({', '.join(hex(a) for a in args)})")
            if pname == 'calloc':
                return self.calloc(args[0], args[1])
            if pname == 'free':
                return 0
            if pname == 'memset':
                m.write(args[0], bytes([args[1] & 0xFF]) * args[2])
                return args[0]
            TRACE.append(f"  !! UNMODELED libc {pname}")
            return 0
        name = NATIVE_NAMES.get(fn, f"sub_{fn:#x}")
        TRACE.append(f"  NATIVE {name}({', '.join(hex(a) for a in args)})")
        if fn == 0x3438:      # memmove (dst, src, n)
            dst, srcp, n = args[0], args[1], args[2]
            m.write(dst, m.read(srcp, n))
            return dst
        if fn == 0x3364:      # memcpy (0x3364): (dst, src, n) -> dst
            dst, src = args[0], args[1]
            n = args[2] if len(args) > 2 else 0
            if n:
                m.write(dst, m.read(src, n))
            return dst
        if fn == 0x3720:      # TEA-variant CBC core: (len, in, out) per README 4b.1 (arg order TBD by trace)
            return self.model_3720(args)
        if fn == 0xEE88:      # AES-CTR ctx init: (ctx, key, counter16)
            ctx, key, ctr_src = args[0], args[1], args[2]
            kb = m.read(key, 16)
            rk = aes_key_expand(kb, 4, 6)
            self.aes_ctx = getattr(self, 'aes_ctx', {})
            self.aes_ctx[ctx] = (rk, 6)
            m.write(ctx + 0xB0, m.read(ctr_src, 16))
            return 0
        if fn == 0xF680:      # AES-CTR: (ctx, buf, len) in place
            ctx, buf, ln = args[0], args[1], args[2]
            rk, nr = self.aes_ctx[ctx]
            ctr = int.from_bytes(m.read(ctx + 0xB0, 16), 'big')
            data = bytearray(m.read(buf, ln))
            for i in range(0, ln, 16):
                ks = aes_encrypt_block(rk, nr, ctr.to_bytes(16, 'big'))
                for j in range(min(16, ln - i)):
                    data[i + j] ^= ks[j]
                ctr = (ctr + 1) & ((1 << 128) - 1)
            m.write(buf, bytes(data))
            m.write(ctx + 0xB0, ctr.to_bytes(16, 'big'))
            return 0
        if fn == 0x41C8:      # repeating 8-byte XOR: (buf, len)
            buf, ln = args[0], args[1]
            key = m.read(0x2130, 8)
            data = bytearray(m.read(buf, ln))
            for i in range(ln):
                data[i] ^= key[i & 7]
            m.write(buf, bytes(data))
            return 0
        if fn == 0xECAC:      # byte quicksort: (buf, len)
            buf, ln = args[0], args[1]
            m.write(buf, bytes(sorted(m.read(buf, ln))))
            return 0
        if fn == 0xE840:      # urandom read: (buf, len)
            buf, ln = args[0], args[1]
            m.write(buf, self.rng.urandom(ln))
            return ln
        if fn == 0xE964:  # mod2_b (pad strip): stub args are 2-field {buf, len};
            # mod2_b stores the pad count at args+12, which is its return channel
            self.run_program(0x2A80, args, pools=(0x140D0, 0x140D8), two_field=True)
            return self.mem.r32(self.last_args_addr + 12)
        if fn == 0xEAF8:  # mod2_c (sort count): 2-field {buf, count}, pools NULL per stub decompile
            return self.run_program(0x2B10, args, pools=(0, 0), two_field=True)
        if fn == 0xF940:      # free
            return 0
        if fn in (0xF960, 0x3538):  # memset (PLT and the .data-slot copy at 0x3538)
            m.write(args[0], bytes([args[1] & 0xFF]) * args[2])
            return args[0]
        TRACE.append(f"  !! UNMODELED NATIVE {fn:#x}")
        return 0

    def model_3720(self, args):
        """FUN_00103720(len, in, out) per README 4b.1. Arg order confirmed by trace context."""
        m = self.mem
        ln, inp, outp = args[0], args[1], args[2]
        if ln % 8 != 0:
            return -1 & M64
        iv = bytearray(self.rng.urandom(8))
        iv[4:8] = bytes.fromhex('a3e1eaf4')
        rnd16 = self.rng.urandom(16)
        k = [int.from_bytes(rnd16[4 * i:4 * i + 4], 'big') for i in range(4)]
        rounds = 16 + 4 * (int.from_bytes(iv[0:4], 'little') % 5)
        data = bytearray(m.read(inp, ln))
        prev = bytes(iv)
        for off in range(0, ln, 8):
            blk = bytes(data[off + j] ^ prev[j] for j in range(8))
            v0 = int.from_bytes(blk[0:4], 'big')
            v1 = int.from_bytes(blk[4:8], 'big')
            v0, v1 = tea_encrypt_block(k, v0, v1, rounds)
            prev = v0.to_bytes(4, 'big') + v1.to_bytes(4, 'big')
            data[off:off + 8] = prev
        self.rng.srand(0x5EED)
        idx = []
        samples = []
        for _ in range(12):
            i = self.rng.rand() % min(ln, 0xFF)
            idx.append(i)
            samples.append(data[i])
        # stub 0xEAF8 (mod2_c) dedups the sorted buffer in place and returns the
        # distinct count; the mask loop skips exactly the distinct sorted indices
        sorted_idx = sorted(set(idx))
        cnt = len(sorted_idx)
        out = bytearray(data)
        consumed = 0
        for pos in range(ln):
            if consumed < cnt and pos == sorted_idx[consumed]:
                consumed += 1
            else:
                out[pos] ^= samples[pos % 12]
        trailer = bytearray()
        idx2 = list(idx)
        # native swaps rnd16[3] <-> indices[5]; BOTH swapped values are used:
        # trailer indices carry rnd16[3] at [5], masked rnd16 carries indices[5] at [3]
        idx2[5] = rnd16[3]
        rnd16 = bytearray(rnd16)
        rnd16[3] = idx[5]
        trailer += bytes(idx2)
        xkey = bytes.fromhex('117393172aaef5ad')
        trailer += bytes(rnd16[i] ^ xkey[i & 7] for i in range(16))
        trailer += bytes(iv[i] ^ xkey[i] for i in range(4))
        m.write(outp, bytes(out) + bytes(trailer))
        return 0

    # ---------------- program runner ----------------
    def run_program(self, prog_addr, stub_args, pools=(0x139E8, 0x139F0), two_field=False):
        """Main stubs: stub_args = (in_ptr, in_len, out_ptr, version).
        Module-2 stubs (0xE964/0xEAF8): two_field=True, stub_args = (buf, len u32),
        args struct is exactly {u64 buf @0, u32 len @8} per stub decompiles.
        Returns regs[0] at VM exit."""
        m = self.mem
        self.depth += 1
        frame_top = STACK_BASE + 0x80000 - 0x1000 * self.depth
        args_addr = frame_top
        self.last_args_addr = args_addr
        m.w64(args_addr + 0, stub_args[0])
        m.w32(args_addr + 8, stub_args[1])
        if not two_field:
            m.w64(args_addr + 16, stub_args[2] if len(stub_args) > 2 else 0)
            m.w32(args_addr + 24, stub_args[3] if len(stub_args) > 3 else 4)
        regs = [0] * 32
        regs[4] = args_addr
        regs[5] = pools[0]
        regs[6] = pools[1]
        regs[7] = 0x4454
        regs[29] = frame_top - 0x2000
        regs[31] = EXIT_ADDR
        pc = prog_addr
        result_cell = frame_top + 0x100
        steps = 0
        while True:
            steps += 1
            if steps > 200000:
                TRACE.append("  !! STEP LIMIT")
                break
            w = m.r32(pc)
            op = w & 0x3F
            cur = pc
            pc += 4
            if op == 17:
                h = T17[(w >> 6) & 0x3F]
            elif op == 4:
                h = T4[(w >> 6) & 0x3F]
            else:
                h = MAIN[op]
            npc = self.exec_handler(h, w, regs, pc, prog_addr)
            if npc == 'HALT':
                break
            if npc is not None:
                pc = npc
        self.depth -= 1
        return regs[0]

    def exec_handler(self, h, w, R, pc, prog_base):
        m = self.mem
        # memory ops
        if h == 0xB964:  # op0 ld32s + side store
            v = sext32(m.r32((R[Fe(w)] + sx16(w, IMM0)) & M64))
            R[Ff(w)] = v & M64
            return None
        if h == 0xC43C:
            R[Fd(w)] = sext32(m.r32((R[Fc(w)] + sx16(w, IMM1)) & M64)) & M64
            return None
        if h == 0xE088:
            m.w16((R[Fo(w)] + sx16(w, IMM3)) & M64, R[Fq(w)])
            return None
        if h == 0xA420:  # op13 jmp
            return prog_base + gather(w, IMM26J) * 4
        if h == 0x9868:
            R[Fb(w)] = (R[Fa(w)] + sx16(w, IMM15)) & M64
            return None
        if h == 0xDE9C:
            m.wb((R[Fa(w)] + sx16(w, IMM16)) & M64, R[Fr(w)])
            return None
        if h == 0xCFF4:
            m.w32((R[Fe(w)] + sx16(w, IMM22)) & M64, R[Ff(w)])
            return None
        if h == 0xB890:
            R[Fh(w)] = m.r64((R[Fg(w)] + sx16(w, IMM24)) & M64)
            return None
        if h == 0xCF1C:
            m.w64((R[Fa(w)] + sx16(w, IMM26)) & M64, R[Fr(w)])
            return None
        if h == 0xC630:
            R[Fs(w)] = m.rb((R[Fg(w)] + sx16(w, IMM40)) & M64)
            return None
        # immediate ALU
        if h == 0x9E00:
            R[Fk(w)] = 1 if R[Fc(w)] < (sx16(w, IMM26) & M64) else 0
            return None
        if h == 0xA278:
            R[Fi(w)] = R[Fg(w)] | gather(w, IMM48)
            return None
        if h == 0xA0C8:
            R[Fj(w)] = sext32(gather(w, IMM52) << 16) & M64
            return None
        if h == 0x9FF8:
            R[Fk(w)] = u32(R[Fc(w)]) & gather(w, IMM53)
            return None
        if h == 0x9C6C:
            R[Fd(w)] = sext32(s32(R[Fc(w)]) + sx16(w, IMM1)) & M64
            return None
        if h == 0x9D1C:  # op55 slts imm (NEON gather TBD) - treat imm as 0 pending
            TRACE.append(f"  !! op55 at {pc-4:#x} imm TBD")
            return None
        # branches
        if h == 0xACB8:  # beq skip
            if R[Fa(w)] == R[Fl(w)]:
                return pc + sx16(w, IMM45) * 4
            return None
        if h == 0xAF1C:  # bne skip (NEON-gather imm; two sites resolved structurally)
            # encrypt word 174: skip +20 -> word 195 (path B) when cond != 0;
            #   cond reg holds h in {0..3}, sltu(h,66)=1 always -> path B always taken,
            #   words 175-189 (path A) are a decoy duplicate.
            # decrypt word 17: skip +204 -> word 222 (epilogue) when len-gate fails.
            site = (prog_base, (pc - 4 - prog_base) // 4)
            skip = {0x21A0: 20, 0x25E0: 204}.get(prog_base)
            if site[1] in (174, 17) and skip is not None:
                if R[Fe(w)] != R[Fj(w)]:
                    return pc + skip * 4
                return None
            TRACE.append(f"  !! op20 bne at {pc-4:#x}: r{Fe(w)}={R[Fe(w)]:#x} r{Fj(w)}={R[Fj(w)]:#x} imm TBD")
            return None
        # op17 group ALU
        if h == 0x535C:
            R[Fl(w)] = sext32(s32(R[Fn(w)]) >> Fm(w)) & M64
            return None
        if h == 0x52E8:
            R[Fo(w)] = sext32(s32(R[Fl(w)]) << Fm(w)) & M64
            return None
        if h == 0x4FF0:  # shr32 / ror32 dual
            if (Fo(w) & 1) == 0:
                src = ((w >> 0x1B) & 0x1E) | ((w >> 0x11) & 1)
                R[Fn(w)] = sext32(u32(R[src]) >> Fl(w)) & M64
            else:
                src = ((w >> 0x1B) & 0x1E) | ((w >> 0x16) & 1)
                sh = Fm(w)
                v = u32(R[src])
                R[Fl(w)] = sext32(((v >> sh) | (v << ((32 - sh) & 31))) & 0xFFFFFFFF) & M64
            return None
        if h == 0x67D8:
            R[Fo(w)] = R[Fn(w)] & R[Fl(w)]
            return None
        if h == 0x5624:
            R[Fo(w)] = (R[Fn(w)] + R[Fm(w)]) & M64
            return None
        if h == 0x57F4:
            R[Fo(w)] = (R[Fl(w)] - R[Fm(w)]) & M64
            return None
        if h == 0x6600:
            R[Fo(w)] = 1 if R[Fl(w)] < R[Fn(w)] else 0
            return None
        if h == 0x6844:
            R[Fo(w)] = R[Fn(w)] | R[Fl(w)]
            return None
        if h == 0x5CF0:
            R[Fo(w)] = sext32(s32(R[Fm(w)]) - s32(R[Fl(w)])) & M64
            return None
        if h == 0x59D4:
            R[Fm(w)] = sext32(s32(R[Fo(w)]) + s32(R[Fl(w)])) & M64
            return None
        if h == 0x85A0:  # op4.3 bfx
            R[Fo(w)] = (R[Fn(w)] >> Fm(w)) & ((1 << (Fl(w) + 1)) - 1)
            return None
        # jumps / calls
        if h == 0x6C40 or h == 0x6B74:
            if h == 0x6B74:
                R[Fl(w)] = pc  # return address (next word)
                target = R[Fo(w)]
            else:
                target = R[Fn(w)]
            return self.do_jump(target, R, pc)
        if h == 0xE51C:
            return 'HALT'
        TRACE.append(f"  !! UNHANDLED handler {h:#x} word {w:08x} at {pc-4:#x}")
        return 'HALT'

    def do_jump(self, target, R, pc):
        if target == EXIT_ADDR:
            return 'HALT'
        if target == 0x4454:  # native-call escape: trampoline in r4, descriptor in r5
            tramp, desc = R[4], R[5]
            TRACE.append(f"  CALLSITE tramp={tramp:#x} desc={desc:#x} raw={[hex(self.mem.r64(desc+8*i)) for i in range(4)]}")
            m = self.mem
            fn = m.r64(desc)
            a0 = m.r64(desc + 8)
            a1 = m.r64(desc + 16)
            if tramp in (0x43C4, 0x4404):
                res = self.native_call(fn, (a0, a1), desc)
                if tramp == 0x43C4:
                    m.w64(desc + 24, res & M64)
                else:
                    m.w32(desc + 24, res & 0xFFFFFFFF)
            elif tramp in (0x43E4, 0x4430):
                a2 = m.r64(desc + 24)
                res = self.native_call(fn, (a0, a1, a2), desc)
                if tramp == 0x43E4:
                    m.w64(desc + 32, res & M64)
                else:
                    m.w32(desc + 32, res & 0xFFFFFFFF)
            elif tramp == 0x4424:
                self.native_call(fn, (a0,), desc)
            elif tramp == 0xE53C:  # tail: fn(a0, byte[a1slot], a2)
                self.native_call(fn, (a0, m.rb(desc + 16), m.r64(desc + 24)), desc)
            elif tramp == 0xE550:  # 3-arg, result -> desc+0x20
                res = self.native_call(fn, (a0, a1, m.r64(desc + 24)), desc)
                m.w64(desc + 0x20, res & M64)
            elif tramp == 0xE570:  # 2-arg, result -> desc+0x18
                res = self.native_call(fn, (a0, a1), desc)
                m.w64(desc + 0x18, res & M64)
            elif tramp in (0xE590, 0xE5A4):  # tail 3-arg
                self.native_call(fn, (a0, a1, m.r64(desc + 24)), desc)
            elif tramp == 0xE5B8:  # fn(a0, w1=[desc+0x10] u32), w0 result -> desc+0x14
                res = self.native_call(fn, (a0, m.r32(desc + 16)), desc)
                m.w32(desc + 0x14, res & 0xFFFFFFFF)
            elif tramp == 0xEE64:  # module-2: fn(a0, w1=[desc+0x10] u32, a2=[desc+0x18]), result -> desc+0x20
                res = self.native_call(fn, (a0, m.r32(desc + 16), m.r64(desc + 24)), desc)
                m.w64(desc + 0x20, res & M64)
            else:
                TRACE.append(f"  !! unknown trampoline {tramp:#x} desc {desc:#x} fn {fn:#x}")
            return None
        if target == 0x4460:
            TRACE.append("  !! VM-recursion escape hit - unmodeled")
            return None
        if 0x2070 <= target < 0x2C7B or 0x21A0 <= target < 0x2C00:
            return target  # bytecode jump
        TRACE.append(f"  !! jump to unexpected target {target:#x}")
        return 'HALT'

NATIVE_NAMES = {
    0x3364: 'copy_3364', 0x3438: 'helper_3438', 0x3720: 'tea_core_3720',
    0xEE88: 'aes_ctr_init_ee88', 0xF680: 'aes_ctr_f680', 0x41C8: 'xor_41c8',
    0xECAC: 'bytesort_ecac', 0xE840: 'urandom_e840', 0xE964: 'mod2_stub_e964',
    0xEAF8: 'mod2_stub_eaf8', 0xF940: 'free', 0xF960: 'memset',
}

def main():
    mem = Mem()
    load_image(mem)
    vm = VM(mem)
    payload = bytes(range(1, 41))  # 40-byte test payload
    in_addr = HEAP_BASE + 0x10000
    out_len_addr = HEAP_BASE + 0x20000
    mem.write(in_addr, payload)
    TRACE.append(f"=== ENCRYPT program, input {len(payload)} bytes at {in_addr:#x}")
    res = vm.run_program(0x21A0, (in_addr, len(payload), out_len_addr, 4))
    TRACE.append(f"=== result cell: {res:#x}; out_len cell: {mem.r64(out_len_addr):#x}")
    outlen = mem.r64(out_len_addr)
    # the calloc'd out buffer is the first heap allocation (HEAP_BASE)
    TRACE.append(f"=== out buffer ({outlen} bytes): {mem.read(HEAP_BASE, outlen).hex()}")
    TRACE.append(f"=== input was: {payload.hex()}")
    print('\n'.join(TRACE))

if __name__ == '__main__':
    main()

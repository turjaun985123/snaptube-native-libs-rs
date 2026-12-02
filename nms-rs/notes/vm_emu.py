#!/usr/bin/env python3
"""VM emulator for libnms.so opcode 224 (FUN_0012b4f4's program at
ELF 0x10410). Adapted from the pglarmor emulator; see vm_lift.py for
the ISA evidence. Executes the lifted bytecode against a sparse
memory model of the .so (relocations applied at base 0), a fake
JNIEnv and fake Java objects, and traces every native call so the
opcode-224 composition can be read off the trace.
"""
import struct, sys
sys.path.insert(0, '/home/hatch/workspace/snaptube-libs/nms-rs/notes')
from vm_lift import (MAIN, T17, T4, HALT, T17_HALT, Fa, Fb, Fc, Fd, Fe, Ff, Fg,
                     Fh, Fi, Fj, Fk, Fl, Fm, Fn, Fo, Fq, Fr, Fs, gather, sx,
                     IMM0, IMM1, IMM3, IMM16, IMM22, IMM15, IMM24, IMM26,
                     IMM40, IMM45, IMM48, IMM52, IMM26J, IMM43, sx16,
                     neon_imm_sx, data as SO_DATA, relas, v2o)

M64 = (1 << 64) - 1


def sext32(v):
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def u32(v): return v & 0xFFFFFFFF
def s32(v): return sext32(v)


def mum(a, b):
    """FUN_0013db38: 128-bit product, returns (low64, high64)."""
    t = (a & M64) * (b & M64)
    return t & M64, (t >> 64) & M64


def mix(a, b):
    """FUN_0013da44: low64(a*b) ^ high64(a*b) (wyhash _wymix)."""
    lo, hi = mum(a, b)
    return lo ^ hi


class Mem:
    def __init__(self):
        self.pages = {}

    def _page(self, a):
        p = a >> 16
        if p not in self.pages:
            self.pages[p] = bytearray(1 << 16)
        return self.pages[p]

    def rb(self, a): return self._page(a)[a & 0xFFFF]
    def wb(self, a, v): self._page(a)[a & 0xFFFF] = v & 0xFF

    def read(self, a, n): return bytes(self.rb(a + i) for i in range(n))

    def write(self, a, bs):
        for i, b in enumerate(bs):
            self.wb(a + i, b)

    def r16(self, a): return struct.unpack('<H', self.read(a, 2))[0]
    def r32(self, a): return struct.unpack('<I', self.read(a, 4))[0]
    def r64(self, a): return struct.unpack('<Q', self.read(a, 8))[0]
    def w16(self, a, v): self.write(a, struct.pack('<H', v & 0xFFFF))
    def w32(self, a, v): self.write(a, struct.pack('<I', v & 0xFFFFFFFF))
    def w64(self, a, v): self.write(a, struct.pack('<Q', v & M64))

    def cstr(self, a, maxn=512):
        out = bytearray()
        for i in range(maxn):
            b = self.rb(a + i)
            if b == 0:
                break
            out.append(b)
        return bytes(out)


def load_image(mem):
    # ELF segments: identity vaddr==fileoff below 0x43F10;
    # .data.rel.ro vaddr = off + 0x4000; .data/.bss vaddr = off + 0x8000.
    mem.write(0, SO_DATA[:0x3FF10])
    mem.write(0x43F10, SO_DATA[0x3FF10:0x482F0])
    mem.write(0x4C2F0, SO_DATA[0x482F0:0x493F8])
    # relocations: RELATIVE stored = addend (load base 0)
    for off, add in relas.items():
        mem.w64(off, add & M64)


# ---------------------------------------------------------------- JNI model
# Android JNINativeInterface index = vtable offset / 8 (the table has
# four reserved slots; e.g. NewStringUTF = 167 @ 0x538,
# GetObjectArrayElement = 173 @ 0x568 — anchored in vm_lift notes).
JNI_NAMES = {
    6: 'FindClass', 7: 'FromReflectedMethod', 20: 'NewGlobalRef',
    23: 'DeleteLocalRef', 24: 'IsSameObject', 33: 'GetMethodID',
    34: 'CallObjectMethod', 35: 'CallObjectMethodV', 36: 'CallObjectMethodA',
    37: 'CallBooleanMethod', 49: 'CallIntMethod', 52: 'CallLongMethod',
    61: 'CallVoidMethod', 94: 'GetFieldID', 95: 'GetObjectField',
    100: 'GetIntField', 101: 'GetLongField', 113: 'GetStaticMethodID',
    114: 'CallStaticObjectMethod', 128: 'CallStaticIntMethod',
    144: 'GetStaticFieldID', 163: 'NewString', 167: 'NewStringUTF',
    168: 'GetStringUTFLength', 169: 'GetStringUTFChars',
    170: 'ReleaseStringUTFChars', 171: 'GetArrayLength',
    172: 'NewObjectArray', 173: 'GetObjectArrayElement',
    174: 'SetObjectArrayElement', 176: 'NewByteArray',
    184: 'GetByteArrayElements', 185: 'GetByteArrayRegion',
    192: 'ReleaseByteArrayElements', 208: 'SetByteArrayRegion',
    228: 'ExceptionCheck', 229: 'ExceptionOccurred',
}

ENV = 0x30000000
VTABLE = 0x30001000
HEAP = 0x20000000
STACK_F = 0x10000000          # VM frame base F (stub's sp+0x730)
ARGS = 0x10010000             # {env, arg, result}
EXIT_ADDR = 0xDEAD0000        # continuation[2] sentinel (stub LR)
THUNK = 0x3DE18               # continuation[0] native-call trampoline
PROG = 0x10410

TRACE = []


class JavaHeap:
    """Fake Java objects: handle -> dict(kind=..., ...)."""
    def __init__(self):
        self.objs = {}
        self.next = 0x50000000

    def new(self, obj):
        h = self.next
        self.next += 0x10
        self.objs[h] = obj
        return h

    def get(self, h):
        return self.objs.get(h)


class VM:
    def __init__(self, mem, jheap):
        self.mem = mem
        self.jh = jheap
        self.heap_next = HEAP
        self.trace_calls = []

    def calloc(self, n, sz=1):
        a = self.heap_next
        self.heap_next += (n * sz + 15) & ~15
        return a

    # ---------------- JNI ----------------
    def jni_call(self, idx, args):
        m = self.mem
        name = JNI_NAMES.get(idx, f'jni_{idx}')
        desc = ', '.join(hex(a) for a in args)
        TRACE.append(f"  JNI {name}({desc})")
        env = args[0]
        if idx == 6:    # FindClass(env, name)
            nm = m.cstr(args[1]).decode('utf-8', 'replace')
            h = self.jh.new({'kind': 'class', 'name': nm})
            TRACE.append(f"    -> class {nm} = {h:#x}")
            return h
        if idx == 167:  # NewStringUTF(env, bytes)
            s = m.cstr(args[1])
            h = self.jh.new({'kind': 'String', 'value': s})
            TRACE.append(f"    -> String {s!r} = {h:#x}")
            return h
        if idx == 169:  # GetStringUTFChars(env, jstring, isCopy)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'String':
                a = self.calloc(len(o['value']) + 1)
                m.write(a, o['value'] + b'\0')
                TRACE.append(f"    -> char* {o['value']!r} @ {a:#x}")
                return a
            TRACE.append("    -> NULL (not a String)")
            return 0
        if idx == 170:  # ReleaseStringUTFChars
            return 0
        if idx == 168:  # GetStringUTFLength
            o = self.jh.get(args[1])
            return len(o['value']) if o and o['kind'] == 'String' else 0
        if idx == 171:  # GetArrayLength(env, array)
            o = self.jh.get(args[1])
            if o and o['kind'] in ('Object[]', 'byte[]'):
                n = len(o['elems']) if o['kind'] == 'Object[]' else len(o['value'])
                TRACE.append(f"    -> {n}")
                return n
            return 0
        if idx == 173:  # GetObjectArrayElement(env, array, index)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'Object[]':
                h = o['elems'][args[2]]
                TRACE.append(f"    -> elem[{args[2]}] = {h:#x} {self.jh.get(h)}")
                return h
            TRACE.append("    -> NULL (not an Object[])")
            return 0
        if idx == 174:  # SetObjectArrayElement(env, array, index, value)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'Object[]':
                o['elems'][args[2]] = args[3]
            return 0
        if idx == 172:  # NewObjectArray(env, len, class, init)
            h = self.jh.new({'kind': 'Object[]', 'elems': [args[3]] * args[1]})
            return h
        if idx == 176:  # NewByteArray(env, len)
            h = self.jh.new({'kind': 'byte[]', 'value': bytearray(args[1])})
            return h
        if idx == 184:  # GetByteArrayElements(env, array, isCopy)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'byte[]':
                a = self.calloc(len(o['value']))
                m.write(a, bytes(o['value']))
                TRACE.append(f"    -> byte* @ {a:#x} len {len(o['value'])}")
                return a
            return 0
        if idx == 185:  # GetByteArrayRegion(env, array, start, len, buf)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'byte[]':
                m.write(args[4], bytes(o['value'][args[2]:args[2] + args[3]]))
            return 0
        if idx == 208:  # SetByteArrayRegion(env, array, start, len, buf)
            o = self.jh.get(args[1])
            if o and o['kind'] == 'byte[]':
                o['value'][args[2]:args[2] + args[3]] = m.read(args[4], args[3])
            return 0
        if idx == 192:  # ReleaseByteArrayElements
            return 0
        if idx in (33, 113):  # GetMethodID / GetStaticMethodID(env, class, name, sig)
            nm = m.cstr(args[2]).decode('utf-8', 'replace')
            sg = m.cstr(args[3]).decode('utf-8', 'replace')
            h = self.jh.new({'kind': 'method', 'name': nm, 'sig': sg,
                             'class': args[1]})
            TRACE.append(f"    -> method {nm}{sg} = {h:#x}")
            return h
        if idx in (34, 36, 114):  # CallObjectMethod(A) / CallStaticObjectMethodA
            return self.call_object_method(args)
        if idx == 37:  # CallBooleanMethodA(env, obj, method, args)
            r = self.call_object_method(args)
            return r if isinstance(r, int) else 0
        if idx == 49:  # CallIntMethodA
            r = self.call_object_method(args)
            return r if isinstance(r, int) else 0
        if idx == 52:  # CallLongMethodA
            r = self.call_object_method(args)
            return r if isinstance(r, int) else 0
        if idx == 61:  # CallVoidMethodA
            self.call_object_method(args)
            return 0
        if idx in (228, 229):  # ExceptionCheck / ExceptionOccurred
            return 0
        if idx == 20:  # NewGlobalRef
            return args[1]
        if idx == 23:  # DeleteLocalRef
            return 0
        TRACE.append(f"  !! UNMODELED JNI {name}")
        return 0

    def call_object_method(self, args):
        """args = (env, obj, methodID, varargs ptr...) for the A forms:
        the 4th argument points at an array of jvalue (8 bytes each)."""
        m = self.mem
        obj_h, mid_h = args[1], args[2]
        obj = self.jh.get(obj_h)
        mid = self.jh.get(mid_h)
        va = args[3] if len(args) > 3 else 0
        mname = mid['name'] if mid else '?'
        msig = mid['sig'] if mid else '?'
        TRACE.append(f"    call {mname}{msig} on {obj}")
        if obj and obj['kind'] == 'class':
            cname = obj['name']
            if cname == 'java/util/HashMap' and mname == '<init>':
                h = self.jh.new({'kind': 'HashMap', 'map': {}})
                TRACE.append(f"    -> new HashMap {h:#x}")
                return h
            if cname == 'java/lang/Integer' and mname == 'valueOf':
                v = m.r64(va) if va else 0
                h = self.jh.new({'kind': 'Integer', 'value': s32(v)})
                TRACE.append(f"    -> Integer({s32(v)}) = {h:#x}")
                return h
            if cname == 'java/lang/Long' and mname == 'valueOf':
                v = m.r64(va) if va else 0
                h = self.jh.new({'kind': 'Long', 'value': v})
                TRACE.append(f"    -> Long({v}) = {h:#x}")
                return h
            if cname == 'java/lang/Boolean' and mname == 'valueOf':
                v = m.r64(va) if va else 0
                h = self.jh.new({'kind': 'Boolean', 'value': bool(v)})
                TRACE.append(f"    -> Boolean({bool(v)}) = {h:#x}")
                return h
            if cname == 'java/lang/String' and mname == 'valueOf':
                return args[3] if len(args) > 3 else 0
        if obj and obj['kind'] == 'HashMap' and mname == 'put':
            k = m.r64(va) if va else 0
            v = m.r64(va + 8) if va else 0
            obj['map'][k] = v
            TRACE.append(f"    put({self.jh.get(k)} -> {self.jh.get(v)})")
            return 0
        if obj and obj['kind'] == 'String' and mname == 'getBytes':
            h = self.jh.new({'kind': 'byte[]',
                             'value': bytearray(obj['value'])})
            TRACE.append(f"    -> byte[] {bytes(obj['value'])!r} = {h:#x}")
            return h
        if obj and obj['kind'] == 'String' and mname == 'length':
            return len(obj['value'])
        if obj and mname == 'intValue':
            return obj.get('value', 0)
        if obj and mname == 'longValue':
            return obj.get('value', 0)
        if obj and mname == 'booleanValue':
            return 1 if obj.get('value') else 0
        TRACE.append(f"  !! UNMODELED method {mname}{msig} on {obj}")
        return 0

    # ---------------- native calls ----------------
    # The wrapper family at 0x3DC04..0x3DE18 (see vm_lift notes):
    # each takes desc in x0, calls desc[0] with a wrapper-specific
    # argument projection, and stores the result at a fixed slot.
    #   3DC04: fn(a0, a1, w2=u32@+0x18)        -> @+0x20
    #   3DC28: fn(a0, a1)                      -> @+0x18
    #   3DC48: fn(a0)                          -> @+0x10
    #   3DC64: fn(a0, a1)                      -> w0 @+0x18
    #   3DC84: fn(a0, a1)                      -> @+0x18
    #   3DCA4: fn(a0, a1, w2)                  -> @+0x20
    #   3DCC8: fn(a0, w1=u32@+0x10, a2@+0x18)  -> @+0x20
    #   3DCEC: tail fn(a0, a1)   [desc order: a0@+8, a1@+16, fn@+0]
    #   3DCFC: fn(a0)                          -> w0 @+0x8
    #   3DD18: fn(byte@+8)                     -> @+0x10
    #   3DD38: fn(a0, a1, a2, a3@+0x20)        -> @+0x28
    #   3DD5C: tail fn(a0)       [fn@+0, a0@+8]
    #   3DD68: tail fn(a0, byte@+0x10, a2@+0x18) [fn@+0, a0@+8]
    #   3DD7C: fn(a0, a1, a2)                  -> @+0x20
    #   3DD9C: fn(a0, w1, a2)                  -> @+0x20
    #   3DDC0: fn(a0)                          -> @+0x10
    #   3DDDC: tail fn(a0, w1@+0x10, a2@+0x18, a3@+0x20, a4@+0x28,
    #                byte@+0x30) [fn@+0, a0@+8]
    #   3DDFC: fn(a0, a1)                      -> @+0x18
    def native_call(self, fn, desc):
        m = self.mem
        g = lambda o: m.r64(desc + o)
        # subprogram (0xF0E0) wrapper family at 0x355C8+
        if 0x355C8 <= fn <= 0x356BC:
            inner = g(0)
            if fn == 0x355C8:      # fn(a0, a1, a2) -> @+0x20
                res = self.invoke(inner, (g(8), g(16), g(24)))
                m.w64(desc + 0x20, res & M64)
            elif fn == 0x355E8:    # fn(a0, a1) -> @+0x18
                res = self.invoke(inner, (g(8), g(16)))
                m.w64(desc + 0x18, res & M64)
            elif fn == 0x35608:    # tail fn(a0, a1, w2@+0x18)
                return self.invoke(inner, (g(8), g(16), m.r32(desc + 0x18)))
            elif fn == 0x3561C:    # fn(a0..a3, w4@+0x28, a5) -> w0 @+0x38
                res = self.invoke(inner, (g(8), g(16), g(24), g(32),
                                          m.r32(desc + 0x28), g(0x30)))
                m.w32(desc + 0x38, res & 0xFFFFFFFF)
            elif fn == 0x35648:    # tail fn(a0)
                return self.invoke(inner, (g(8),))
            elif fn == 0x35654:    # fn(a0, a1, a2, w3@+0x20) -> @+0x28
                res = self.invoke(inner, (g(8), g(16), g(24),
                                          m.r32(desc + 0x20)))
                m.w64(desc + 0x28, res & M64)
            elif fn == 0x35678:    # tail fn(a0, a1, a2)
                return self.invoke(inner, (g(8), g(16), g(24)))
            elif fn == 0x3568C:    # tail fn(a0, byte@+0x10, a2)
                return self.invoke(inner, (g(8), m.rb(desc + 0x10), g(24)))
            elif fn == 0x356A0:    # fn(a0, a1) -> w0 @+0x18
                res = self.invoke(inner, (g(8), g(16)))
                m.w32(desc + 0x18, res & 0xFFFFFFFF)
            else:
                TRACE.append(f"  !! subprogram wrapper {fn:#x} unhandled")
            return 0
        # The program sometimes passes a raw pool value as the wrapper:
        # wrapper = raw - 0x114F140 (the r30 decode constant).
        if not (0x3DC04 <= fn <= 0x3DE18) and 0x3DC04 <= fn - 0x114F140 <= 0x3DE18:
            TRACE.append(f"  (wrapper raw {fn:#x} -> {fn - 0x114F140:#x})")
            fn -= 0x114F140
        if fn in (0x3DCEC, 0x3DD5C, 0x3DD68, 0x3DDDC):
            inner = g(0)
            if fn == 0x3DCEC:
                return self.invoke(inner, (g(8), g(16)))
            if fn == 0x3DD5C:
                return self.invoke(inner, (g(8),))
            if fn == 0x3DD68:
                return self.invoke(inner, (g(8), m.rb(desc + 0x10), g(0x18)))
            return self.invoke(inner, (g(8), m.r32(desc + 0x10), g(0x18),
                                       g(0x20), g(0x28), m.rb(desc + 0x30)))
        inner = g(0)
        a0, a1 = g(8), g(16)
        if fn in (0x3DC04, 0x3DCA4):
            res = self.invoke(inner, (a0, a1, m.r32(desc + 0x18)))
            m.w64(desc + 0x20, res & M64)
        elif fn in (0x3DC28, 0x3DC84, 0x3DDFC):
            res = self.invoke(inner, (a0, a1))
            m.w64(desc + 0x18, res & M64)
        elif fn == 0x3DC64:
            res = self.invoke(inner, (a0, a1))
            m.w32(desc + 0x18, res & 0xFFFFFFFF)
        elif fn in (0x3DC48, 0x3DDC0):
            res = self.invoke(inner, (a0,))
            m.w64(desc + 0x10, res & M64)
        elif fn == 0x3DCFC:
            res = self.invoke(inner, (a0,))
            m.w32(desc + 0x8, res & 0xFFFFFFFF)
        elif fn in (0x3DCC8, 0x3DD9C):
            res = self.invoke(inner, (a0, m.r32(desc + 0x10), g(0x18)))
            m.w64(desc + 0x20, res & M64)
        elif fn == 0x3DD18:
            res = self.invoke(inner, (m.rb(desc + 8),))
            m.w64(desc + 0x10, res & M64)
        elif fn == 0x3DD38:
            res = self.invoke(inner, (a0, a1, g(0x18), g(0x20)))
            m.w64(desc + 0x28, res & M64)
        elif fn == 0x3DD7C:
            res = self.invoke(inner, (a0, a1, g(0x18)))
            m.w64(desc + 0x20, res & M64)
        else:
            TRACE.append(f"  NATIVE direct fn={fn:#x} desc={desc:#x}")
            res = self.invoke(fn, (desc,))
        return res

    def hash_35dc0(self, ptr, length, seed_in, secret):
        """FUN_00135dc0: keyed hash (wyhash variant), transcribed from the
        disassembly. secret points at 4 u64s (the table at 0xFE58)."""
        m = self.mem
        sec = [m.r64(secret + 8 * i) for i in range(4)]
        seed = (seed_in ^ mix(sec[0] ^ seed_in, sec[1])) & M64

        def rd64(a): return m.r64(a)
        def rd32(a): return m.r32(a)
        data = m.read(ptr, length)
        if length == 0:
            a = b = 0
        elif length < 4:
            a = ((data[0] << 16) | (data[length >> 1] << 8)
                 | data[length - 1])
            b = 0
        elif length <= 16:
            sh = ((length >> 3) << 2)
            a = (rd32(ptr) << 32) | rd32(ptr + sh)
            b = (rd32(ptr + length - 4) << 32) | rd32(ptr + length - 4 - sh)
        else:
            p, rem = ptr, length
            if rem > 48:
                see1 = see2 = seed
                while rem > 48:
                    seed = mix(rd64(p) ^ sec[1], rd64(p + 8) ^ seed)
                    see1 = mix(rd64(p + 16) ^ sec[2], rd64(p + 24) ^ see1)
                    see2 = mix(rd64(p + 32) ^ sec[3], rd64(p + 40) ^ see2)
                    p += 48
                    rem -= 48
                seed ^= see1 ^ see2
            while rem > 16:
                seed = mix(rd64(p) ^ sec[1], rd64(p + 8) ^ seed)
                p += 16
                rem -= 16
            a = rd64(p + rem - 16)
            b = rd64(p + rem - 8)
        lo, hi = mum(a ^ sec[1], b ^ seed)
        return mix((lo ^ length) ^ sec[0], sec[1] ^ hi)

    def invoke(self, fn, args):
        m = self.mem
        # JNI vtable thunk? pattern: ldr x8,[x0]; ldr xT,[x8,#off]; br xT
        off = JNI_THUNKS.get(fn)
        if off is not None:
            return self.jni_call(off // 8, args)
        name = NATIVE_NAMES.get(fn)
        if name:
            TRACE.append(f"  NATIVE {name}({', '.join(hex(a) for a in args)})")
        else:
            TRACE.append(f"  NATIVE sub_{fn:#x}({', '.join(hex(a) for a in args)})")
        if fn == 0x17998:  # String -> C string via getBytes("utf-8")
            o = self.jh.get(args[1]) if len(args) > 1 else None
            if o and o['kind'] == 'String':
                a = self.calloc(len(o['value']) + 1)
                m.write(a, o['value'] + b'\0')
                return a
            return 0
        if fn == 0x17BA8:  # NewStringUTF(env, char*)
            return self.jni_call(167, (args[0], args[1]))
        if fn == 0x1630C:  # memcpy (byte-copy loop)
            m.write(args[0], m.read(args[1], args[2]))
            return args[0]
        if fn == 0x3DE58:  # syscall trampoline (svc wrapper)
            TRACE.append(f"    syscall nr={args[0]:#x} args={args[1:]}")
            return 0
        if fn == 0x15B24:  # strlen
            return len(m.cstr(args[0]))
        if fn == 0x17B34:  # GetByteArrayElements -> calloc'd C copy
            o = self.jh.get(args[1])
            data = bytes(o['value']) if o and o['kind'] == 'byte[]' else b''
            buf = self.calloc(len(data) + 1)
            m.write(buf, data)
            TRACE.append(f"    byte[] -> C buffer {buf:#x} len={len(data)}")
            return buf
        if fn == 0x35A9C:  # njss(ILjava/lang/Object;)Ljava/lang/Object;
            code, obj = args[1] & 0xFFFFFFFF, args[2]
            TRACE.append(f"    njss({code}, {self.jh.get(obj)})")
            return self.jh.new({'kind': 'String', 'value': b'njss-result',
                                'njss_code': code, 'arg': obj})
        if fn == 0x35D40:  # mix(p0 + idx, p1 ^ (p0 + idx)), pair @0xFE58
            idx = args[0] & 0xFF
            p0 = m.r64(0xFE58 + idx * 16)
            p1 = m.r64(0xFE58 + idx * 16 + 8)
            x0 = (p0 + idx) & M64
            return mix(x0, p1 ^ x0)
        if fn == 0x35DC0:  # keyed hash over bytes (wyhash variant)
            return self.hash_35dc0(args[0], args[1], args[2], args[3])
        if fn == 0x35C40:  # opcode 154's integrity bitmask over .bss slots
            exp = [0x100, 0x2F0, 0x3E0, 0x4D0, 0x5C0, 0x6B0, 0x7A0, 0x890,
                   0x980, 0xA70, 0xB60, 0xC50, 0xD40, 0xE30, 0xF20, 0x1010]
            offs = [0x51B70, 0x51B79, 0x51B89, 0x51B95, 0x51BA5, 0x51BB5,
                    0x51BBF, 0x51BCF, 0x51BD7, 0x51BE7, 0x51BEF, 0x51C00,
                    0x51C10, 0x51C18, 0x51C28, 0x51C30]
            mask = 0
            for i, (o, e) in enumerate(zip(offs, exp)):
                if m.r16(o) != e:
                    mask |= 1 << i
            TRACE.append(f"    integrity bitmask = {mask:#x}")
            return mask
        if fn == 0x2B15C:  # nested VM stub: program @0xF0E0
            return self.run_subprogram(args)
        if fn == 0x2B0D4:  # PKCS#7 pad: malloc copy, pad to 16, *out = buf
            src, ln, outp = args[0], args[1], args[2]
            pad = 0x10 - (ln & 0xF)
            buf = self.calloc(ln + pad + 1)
            m.write(buf, m.read(src, ln))
            m.write(buf + ln, bytes([pad & 0xFF]) * pad)
            m.wb(buf + ln + pad, 0)
            m.w64(outp, buf)
            TRACE.append(f"    pad: len {ln} -> {ln + pad} buf={buf:#x}")
            return ln + pad
        if fn == 0x2A380:  # TEA-family block cipher (in place) -- model
            TRACE.append(f"    cipher FUN_0012a380(key={args[0]:#x}, "
                         f"data={args[1]:#x}, bits={args[2]}) [identity model]")
            return 0
        if fn == 0x2AE68:  # unidentified subprogram helper -- model
            TRACE.append(f"    FUN_0012ae68{args} [identity model]")
            return 0
        if fn == 0x1C214:  # base64 length calculator -- model
            ln = args[2]
            TRACE.append(f"    base64-size(len={ln}) [model]")
            return ((ln + 2) // 3) * 4
        if fn == 0:  # fn-table slots 0x51120/0x51138: no relocations --
            # filled at runtime by the dlsym registration spree
            # (FUN_00137exx). 3-arg form is memset-shaped, 1-arg form is
            # free-shaped; model both by argument count.
            if len(args) >= 3:
                TRACE.append(f"    slot fn memset({args[0]:#x}, "
                             f"{args[1]:#x}, {args[2]:#x}) [dlsym slot]")
                m.write(args[0], bytes([args[1] & 0xFF]) * args[2])
                return args[0]
            if len(args) == 2:  # calloc(n, sz) shape: (1, size)
                p = self.calloc(args[0] * args[1])
                TRACE.append(f"    slot fn calloc({args[0]}, {args[1]}) "
                             f"= {p:#x} [dlsym slot]")
                return p
            TRACE.append(f"    slot fn free({args[0]:#x}) [dlsym slot]")
            return 0
        if fn in PLT_ADDRS:  # libc imports
            return self.libc(PLT_ADDRS[fn], args)
        TRACE.append(f"  !! UNMODELED NATIVE {fn:#x}")
        return 0

    def libc(self, name, args):
        m = self.mem
        if name == 'calloc':
            return self.calloc(args[0], args[1] if len(args) > 1 else 1)
        if name == 'malloc':
            return self.calloc(args[0])
        if name == 'free':
            return 0
        if name == 'memset':
            m.write(args[0], bytes([args[1] & 0xFF]) * args[2])
            return args[0]
        if name in ('memcpy', 'memmove'):
            m.write(args[0], m.read(args[1], args[2]))
            return args[0]
        if name == 'strlen':
            return len(m.cstr(args[0]))
        if name == 'strcmp':
            a, b = m.cstr(args[0]), m.cstr(args[1])
            return 0 if a == b else (1 if a > b else -1 & M64)
        if name == 'strdup':
            s = m.cstr(args[0])
            a = self.calloc(len(s) + 1)
            m.write(a, s + b'\0')
            return a
        TRACE.append(f"  !! UNMODELED libc {name}")
        return 0

    # ---------------- program runner ----------------
    def run(self, arg_handle):
        m = self.mem
        m.w64(ARGS + 0, ENV)
        m.w64(ARGS + 8, arg_handle)
        m.w64(ARGS + 16, 0)
        m.w64(ENV, VTABLE)
        for i in range(240):
            m.w64(VTABLE + 8 * i, 0x60000000 + 8 * i)
        self.run_program(PROG, 0x4C1F0, 0x4C220, ARGS, STACK_F)
        return m.r64(ARGS + 16)

    def run_subprogram(self, args):
        """FUN_0012b15c: packs (p1, p2:u32, p3, p4, p5, p6:u8) and runs
        the VM program at ELF 0xF0E0 with pools 0x4B8B0/0x4B8C0."""
        m = self.mem
        sub_args = 0x10020000
        vals = list(args) + [0] * (6 - len(args))
        m.w64(sub_args + 0, vals[0])
        m.w32(sub_args + 8, vals[1] & 0xFFFFFFFF)
        m.w64(sub_args + 0x10, vals[2])
        m.w64(sub_args + 0x18, vals[3])
        m.w64(sub_args + 0x20, vals[4])
        m.wb(sub_args + 0x28, vals[5] & 0xFF)
        TRACE.append(f"  SUBPROGRAM 0xF0E0 args={[hex(m.r64(sub_args + 8 * i)) for i in range(6)]}")
        self.run_program(0xF0E0, 0x4B8B0, 0x4B8C0, sub_args, 0x11000000)
        TRACE.append(f"  SUBPROGRAM done; args now "
                     f"{[hex(m.r64(sub_args + 8 * i)) for i in range(7)]}")
        return 0

    def run_program(self, prog, pool_a, pool_b, args_addr, F):
        m = self.mem
        prev_prog = getattr(self, 'cur_prog', PROG)
        self.cur_prog = prog
        base = F - 0x118            # register file base (r0 at F-0x118)
        # interpreter initialisation (FUN_0012b4f4 prologue)
        m.w64(F - 0x120, prog)      # PC cell
        m.w64(base + 8 * 0, 0)      # r0 = 0
        m.w64(base + 8 * 4, args_addr)  # r4 = args
        m.w64(base + 8 * 5, pool_a)     # r5 = pool A
        m.w64(base + 8 * 6, pool_b)     # r6 = pool B
        m.w64(base + 8 * 7, THUNK)      # r7 = continuation[0]
        m.w64(base + 8 * 29, (F - 0x130) & ~15)  # r29 = VM stack top
        m.w64(base + 8 * 31, EXIT_ADDR)          # r31 = continuation[2]
        m.w64(F - 0x20, EXIT_ADDR)  # frame cell cont[2]
        steps = 0
        while True:
            steps += 1
            if steps > 500000:
                TRACE.append("  !! STEP LIMIT")
                break
            pc = m.r64(F - 0x120)
            w = m.r32(pc)
            op = w & 0x3F
            idx = (pc - prog) // 4
            if op == 17:
                h = T17[(w >> 6) & 0x3F]
            elif op == 4:
                h = T4[(w >> 6) & 0x3F]
            else:
                h = MAIN[op]
            npc = self.exec_handler(h, op, w, base, F, pc)
            if npc == 'HALT':
                TRACE.append(f"=== HALT prog {prog:#x} at word {idx} "
                             f"after {steps} steps")
                break
            if npc is not None:
                m.w64(F - 0x120, npc)
        self.cur_prog = prev_prog

    def R(self, base, i):
        return self.mem.r64(base + 8 * i)

    def S(self, base, i, v):
        self.mem.w64(base + 8 * i, v & M64)

    def exec_handler(self, h, op, w, base, F, pc):
        m = self.mem
        npc = pc + 4

        def adv():
            return npc
        if op != 17 and op != 4:
            if h == HALT:
                return 'HALT'
            if op == 0:
                v = sext32(m.r32((self.R(base, Fe(w)) + sx16(w, IMM0)) & M64))
                self.S(base, Ff(w), v)
                m.w64(F - 8, v & M64)   # side store *(F-8)
                return adv()
            if op == 1:
                v = sext32(m.r32((self.R(base, Fc(w)) + sx16(w, IMM1)) & M64))
                self.S(base, Fd(w), v)
                return adv()
            if op == 9:
                # handler 0x32844: ld32u R[dst] = *(u32*)(R[base] +
                # sxth(imm16)), imm16 gathered scalar-style:
                #   [0:5]=w[16:21] [5]=w6 [6]=w7 [7]=w8 [8]=w9 [9]=w10
                #   [10]=w26 [11]=w27 [12]=w28 [13]=w29 [14]=w30 [15]=w11
                imm = ((w >> 16) & 31) | (((w >> 6) & 1) << 5) \
                    | (((w >> 7) & 1) << 6) | (((w >> 8) & 1) << 7) \
                    | (((w >> 9) & 1) << 8) | (((w >> 10) & 1) << 9) \
                    | (((w >> 26) & 1) << 10) | (((w >> 27) & 1) << 11) \
                    | (((w >> 28) & 1) << 12) | (((w >> 29) & 1) << 13) \
                    | (((w >> 30) & 1) << 14) | (((w >> 11) & 1) << 15)
                if imm & 0x8000:
                    imm -= 0x10000
                bs = ((w >> 27) & 0x10) | ((w >> 22) & 15)
                ds = ((w >> 17) & 0x10) | ((w >> 12) & 15)
                v = m.r32((self.R(base, bs) + imm) & M64)
                self.S(base, ds, v)
                return adv()
            if op == 13:
                return self.cur_prog + gather(w, IMM26J) * 4
            if op == 15:
                self.S(base, Fb(w), self.R(base, Fa(w)) + sx16(w, IMM15))
                return adv()
            if op == 16:
                m.wb((self.R(base, Fa(w)) + sx16(w, IMM16)) & M64,
                     self.R(base, Fr(w)))
                return adv()
            if op == 19:
                m.write((self.R(base, Fe(w)) + neon_imm_sx(w, 'op19')) & M64,
                        struct.pack('<Q', self.R(base, Fm(w))))
                return adv()
            if op == 20:
                if self.R(base, Fe(w)) != self.R(base, Fj(w)):
                    return npc + neon_imm_sx(w, 'op20') * 4
                return adv()
            if op == 22:
                m.w32((self.R(base, Fe(w)) + sx16(w, IMM22)) & M64,
                      self.R(base, Ff(w)))
                return adv()
            if op == 24:
                self.S(base, Fh(w),
                       m.r64((self.R(base, Fg(w)) + sx16(w, IMM24)) & M64))
                return adv()
            if op == 26:
                m.w64((self.R(base, Fa(w)) + sx16(w, IMM26)) & M64,
                      self.R(base, Fr(w)))
                return adv()
            if op == 40:
                self.S(base, Fs(w),
                       m.rb((self.R(base, Fg(w)) + sx16(w, IMM40)) & M64))
                return adv()
            if op == 43:
                if s32(self.R(base, Fc(w))) > 0:
                    return npc + sx16(w, IMM43) * 4
                return adv()
            if op == 45:
                if self.R(base, Fa(w)) == self.R(base, Fl(w)):
                    return npc + sx16(w, IMM45) * 4
                return adv()
            if op == 48:
                self.S(base, Fi(w), self.R(base, Fg(w)) | gather(w, IMM48))
                return adv()
            if op == 49:
                self.S(base, Fd(w),
                       m.r64((self.R(base, Fc(w)) + sx16(w, IMM24)) & M64))
                return adv()
            if op == 52:
                self.S(base, Fj(w), sext32(gather(w, IMM52) << 16))
                return adv()
            if op == 55:
                v = 1 if s32(self.R(base, Fc(w))) < sx16(w, IMM1) else 0
                # NOTE: op55's immediate is the NEON gather, not IMM1;
                # corrected below in the op==55 branch of the listing:
                v = 1 if s32(self.R(base, Fc(w))) < neon_imm_sx(w, 'op55') else 0
                self.S(base, Fk(w), v)
                return adv()
            if op == 59:
                self.S(base, Fd(w),
                       sext32(s32(self.R(base, Fc(w))) + sx16(w, IMM1)))
                return adv()
            TRACE.append(f"  !! UNHANDLED main op {op} handler {h:#x} word {w:08x} at {pc:#x}")
            return 'HALT'
        if op == 4:
            TRACE.append(f"  !! op4 sub {(w >> 6) & 0x3f} at {pc:#x} unhandled")
            return 'HALT'
        # ---- T17 group ----
        sub = (w >> 6) & 0x3F
        if h == T17_HALT:
            return 'HALT'
        if sub == 3:
            self.S(base, Fo(w),
                   sext32(u32(self.R(base, Fn(w))) << (Fm(w) & 31)))
            return adv()
        if sub == 14:
            self.S(base, Fo(w), self.R(base, Fn(w)) + self.R(base, Fm(w)))
            return adv()
        if sub == 16:
            self.S(base, Fo(w), self.R(base, Fl(w)) - self.R(base, Fm(w)))
            return adv()
        if sub == 23:
            self.S(base, Fo(w), self.R(base, Fn(w)) << (Fm(w) & 63))
            return adv()
        if sub == 29:
            self.S(base, Fl(w), self.R(base, Fn(w)) ^ self.R(base, Fo(w)))
            return adv()
        if sub == 30:
            return self.do_jump(self.R(base, Fn(w)), base, F, pc, link=None)
        if sub == 38:
            if (Fo(w) & 1) == 0:
                self.S(base, Fl(w), self.R(base, Fm(w)) >> (32 + Fn(w)))
            else:
                v = self.R(base, Fn(w))
                sh = 32 + Fm(w)
                self.S(base, Fl(w), ((v >> sh) | (v << ((64 - sh) & 63))) & M64)
            return adv()
        if sub == 44:
            self.S(base, Fo(w), self.R(base, Fn(w)) | self.R(base, Fl(w)))
            return adv()
        if sub == 47:
            v = self.R(base, Fm(w))
            sv = v - (1 << 64) if v & (1 << 63) else v
            self.S(base, Fl(w), (sv >> (Fn(w) & 63)) & M64)
            return adv()
        if sub == 50:
            return self.do_jump(self.R(base, Fo(w)), base, F, pc,
                                link=(Fl(w), npc))
        if sub == 52:
            self.S(base, Fn(w), m.r64(F - 0x10))
            return adv()
        if sub == 53:
            a = self.R(base, Fm(w))
            b = self.R(base, Fl(w))
            sa = a - (1 << 64) if a & (1 << 63) else a
            sb = b - (1 << 64) if b & (1 << 63) else b
            prod = sa * sb
            m.w64(F - 0x18, prod & M64)
            self.S(base, Fo(w), (prod >> 64) & M64)
            return adv()
        TRACE.append(f"  !! UNHANDLED T17 sub {sub} handler {h:#x} word {w:08x} at {pc:#x}")
        return 'HALT'

    def do_jump(self, target, base, F, pc, link):
        m = self.mem
        if link is not None:
            self.S(base, link[0], link[1])
        if target == EXIT_ADDR:
            return 'HALT'
        if target == THUNK:
            fn = self.R(base, 4)
            desc = self.R(base, 5)
            TRACE.append(f"  CALL fn={fn:#x} desc={desc:#x} "
                         f"desc={[hex(m.r64(desc + 8 * i)) for i in range(5)]}")
            self.native_call(fn, desc)
            return pc + 4
        if target == 0x2B4F4:
            TRACE.append("  !! VM-recursion jump to interpreter - unmodeled")
            return 'HALT'
        if self.cur_prog <= target < self.cur_prog + 0x1000:
            return target
        TRACE.append(f"  !! jump to unexpected target {target:#x} at {pc:#x}")
        return 'HALT'


# JNI vtable thunks in .text: ldr x8,[x0]; ldr xT,[x8,#off]; br xT
def _find_jni_thunks():
    out = {}
    for a in range(0x149A0, 0x3FC90 - 12, 4):
        w0, w1, w2 = struct.unpack_from('<III', SO_DATA, a)
        # ldr x8,[x0] = 0xF9400008 ; ldr xT,[x8,#off] ; br xT
        if (w0 == 0xF9400008 and (w1 & 0xFFC00000) == 0xF9400000
                and ((w1 >> 5) & 31) == 8
                and w2 == 0xD61F0000 + ((w1 & 31) << 5)):
            off = ((w1 >> 10) & 0xFFF) * 8
            out[a] = off
    return out


JNI_THUNKS = _find_jni_thunks()

# PLT import addresses: parse .rela.plt + .dynsym via vm_lift's data
def _plt_map():
    out = {}
    # .rela.plt at file 0xB118, 38 entries; PLT stubs at 0x3FC90+0x10*i+...
    # dynsym at 0x2F8, dynstr at 0x8B8
    for i in range(38):
        ro, ri, ra = struct.unpack_from('<QQq', SO_DATA, 0xB118 + 24 * i)
        sym = ri >> 32
        st_name, = struct.unpack_from('<I', SO_DATA, 0x2F8 + 24 * sym)
        end = SO_DATA.find(b'\0', 0x8B8 + st_name)
        name = SO_DATA[0x8B8 + st_name:end].decode()
        out[0x3FC90 + 16 + 0x10 * i] = name
    return out


PLT_ADDRS = {}
try:
    _pm = _plt_map()
    PLT_ADDRS = {v: k for k, v in _pm.items()}
except Exception as e:
    TRACE.append(f"plt map failed: {e}")

NATIVE_NAMES = {
    0x17998: 'String->CString (getBytes utf-8)',
    0x35A84: 'JNI thunk GetObjectArrayElement',
    0x35A90: 'JNI thunk (0x558)',
}


def main():
    mem = Mem()
    load_image(mem)
    jh = JavaHeap()
    # The meta(224) argument, per the first native call, is an
    # Object[]; seed plausible elements (String, byte[]) — the trace
    # shows how each is used.
    s = jh.new({'kind': 'String', 'value': b'feature-hash-seed'})
    b = jh.new({'kind': 'byte[]', 'value': bytearray(b'\x01\x02\x03\x04')})
    arr = jh.new({'kind': 'Object[]', 'elems': [s, b]})
    vm = VM(mem, jh)
    TRACE.append(f"=== opcode 224 program, arg Object[] = {arr:#x} "
                 f"[String, byte[]]")
    res = vm.run(arr)
    TRACE.append(f"=== result slot (args+16) = {res:#x} {jh.get(res)}")
    TRACE.append(f"=== java heap: {jh.objs}")
    print('\n'.join(TRACE))


if __name__ == '__main__':
    main()

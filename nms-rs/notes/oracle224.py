#!/usr/bin/env python3
"""Oracle for opcode 224, transcribed from libnms.so decompilation +
capstone disassembly (see nms-rs/notes/opcode224.md).

Cipher layer: FUN_0012a380 = AES key expansion, FUN_0012a97c = AES
block encrypt, FUN_0012ae68 = AES-CBC driver. This Python implements
standard AES but the key expansion below is written in the exact
BE-word form of the disassembly and cross-checked against the
standard form; the block encrypt is validated against FIPS-197 and
SP 800-38A known-answer vectors.
"""
import struct

M64 = (1 << 64) - 1
SECRET = [0xac631d3ac99556c3, 0xe4d1361756596399,
          0x5cac8d7455697465, 0x474b8d9999b13a1d]  # ELF 0xFE58

# AES S-box (standard; byte-identical to binary table at ELF 0xE64E)
SBOX = []
_s = []
p = q = 1
# generate S-box algorithmically to avoid transcription errors
def _mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a = ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff
        b >>= 1
    return r
inv = [0]*256
for i in range(1, 256):
    for j in range(1, 256):
        if _mul(i, j) == 1:
            inv[i] = j; break
for i in range(256):
    x = inv[i]
    s = x ^ ((x << 1) | (x >> 7)) ^ ((x << 2) | (x >> 6)) ^ \
        ((x << 3) | (x >> 5)) ^ ((x << 4) | (x >> 4)) ^ 0x63
    SBOX.append(s & 0xff)
assert SBOX[:16] == list(bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"))

RCON_BE = [0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
           0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000]
# (table at ELF 0xE750 stored as BE u32s 1,2,4,...; loaded LE on
# AArch64 they appear as 0x01000000 etc. in the BE-word domain)

def sub_word(w):  # FUN_0012a324
    return (SBOX[(w >> 24) & 0xff] << 24) | (SBOX[(w >> 16) & 0xff] << 16) \
        | (SBOX[(w >> 8) & 0xff] << 8) | SBOX[w & 0xff]

def expand_key_2a380(key: bytes, bits: int):
    """Transcription of FUN_0012a380: key words are rev-loaded (BE
    domain), then for i in Nk..Nw: t = w[i-1]; if i%Nk==0:
    t = SubWord(RotWord(t)) ^ Rcon[(i-1)/Nk]; elif Nk==8 and
    i%Nk==4: t = SubWord(t); w[i] = w[i-Nk] ^ t."""
    nk = {128: 4, 192: 6, 256: 8}[bits]
    nw = {128: 44, 192: 52, 256: 60}[bits]
    w = [struct.unpack('>I', key[4*i:4*i+4])[0] for i in range(nk)]
    for i in range(nk, nw):
        t = w[i-1]
        if i % nk == 0:
            # RotWord (ror #0x18 in BE domain = rotate-left 8), SubWord,
            # ^ Rcon[(i-1)/Nk] == RCON_BE[i//Nk - 1]
            t = sub_word(((t << 8) | (t >> 24)) & 0xffffffff) ^ RCON_BE[i//nk - 1]
        elif nk == 8 and i % nk == 4:
            t = sub_word(t)
        w.append((w[i-nk] ^ t) & 0xffffffff)
    # expanded key as bytes (BE words serialised BE = original layout)
    return b''.join(struct.pack('>I', x) for x in w)

def add_round_key(st, rk):  # FUN_0012a4f4: state byte c*4+r ^= rk word byte
    return [b ^ rk[i] for i, b in enumerate(st)]

def sub_bytes(st):  # FUN_0012a5c8
    return [SBOX[b] for b in st]

def shift_rows(st):  # state index = col*4+row (column-major as in 12a97c)
    out = [0]*16
    for r in range(4):
        for c in range(4):
            out[c*4+r] = st[((c+r) % 4)*4+r]
    return out

def mix_columns(st):  # FUN_0012a754 (tables at 0xE78C: {x,2x,3x} stride)
    out = [0]*16
    for c in range(4):
        a = st[4*c:4*c+4]
        out[4*c+0] = _mul(a[0],2) ^ _mul(a[1],3) ^ a[2] ^ a[3]
        out[4*c+1] = a[0] ^ _mul(a[1],2) ^ _mul(a[2],3) ^ a[3]
        out[4*c+2] = a[0] ^ a[1] ^ _mul(a[2],2) ^ _mul(a[3],3)
        out[4*c+3] = _mul(a[0],3) ^ a[1] ^ a[2] ^ _mul(a[3],2)
    return out

def encrypt_block_2a97c(block: bytes, expkey: bytes, bits: int) -> bytes:
    nr = {128: 10, 192: 12, 256: 14}[bits]
    st = add_round_key(list(block), expkey[0:16])
    for rnd in range(1, nr):
        st = sub_bytes(st); st = shift_rows(st); st = mix_columns(st)
        st = add_round_key(st, expkey[16*rnd:16*rnd+16])
    st = sub_bytes(st); st = shift_rows(st)
    st = add_round_key(st, expkey[16*nr:16*nr+16])
    return bytes(st)

def cbc_2ae68(data: bytes, expkey: bytes, bits: int, iv: bytes):
    """FUN_0012ae68: len%16!=0 -> fail(0); chain starts as IV copy;
    per block: block ^= chain; encrypt; chain = ciphertext."""
    if len(data) % 16 != 0:
        return None
    out = bytearray()
    chain = bytes(iv)
    for i in range(0, len(data), 16):
        blk = bytes(x ^ y for x, y in zip(data[i:i+16], chain))
        ct = encrypt_block_2a97c(blk, expkey, bits)
        out += ct
        chain = ct
    return bytes(out)

# ---------------- wyhash variant (FUN_00135dc0 / 35d40 / 3da44 / 3db38)
def mum(a, b):
    t = (a & M64) * (b & M64)
    return t & M64, (t >> 64) & M64
def mix(a, b):
    lo, hi = mum(a, b)
    return lo ^ hi
def seed_mix_0():
    p0, p1 = SECRET[0], SECRET[1]
    return mix(p0, p1 ^ p0)
def wyr8(d, i): return struct.unpack_from('<Q', d, i)[0]
def wyr4(d, i): return struct.unpack_from('<I', d, i)[0]
def hash_35dc0(data: bytes, seed_in: int) -> int:
    sec = SECRET
    seed = seed_in ^ mix(sec[0] ^ seed_in, sec[1])
    ln = len(data)
    if ln == 0:
        a = b = 0
    elif ln < 4:
        a = (data[0] << 16) | (data[ln >> 1] << 8) | data[ln-1]
        b = 0
    elif ln <= 16:
        sh = ((ln >> 3) << 2)
        a = (wyr4(data, 0) << 32) | wyr4(data, sh)
        b = (wyr4(data, ln-4) << 32) | wyr4(data, ln-4-sh)
    else:
        p, rem = 0, ln
        if rem > 48:
            see1 = see2 = seed
            while rem > 48:
                seed = mix(wyr8(data, p) ^ sec[1], wyr8(data, p+8) ^ seed)
                see1 = mix(wyr8(data, p+16) ^ sec[2], wyr8(data, p+24) ^ see1)
                see2 = mix(wyr8(data, p+32) ^ sec[3], wyr8(data, p+40) ^ see2)
                p += 48; rem -= 48
            seed ^= see1 ^ see2
        while rem > 16:
            seed = mix(wyr8(data, p) ^ sec[1], wyr8(data, p+8) ^ seed)
            p += 16; rem -= 16
        a = wyr8(data, p+rem-16)
        b = wyr8(data, p+rem-8)
    lo, hi = mum(a ^ sec[1], b ^ seed)
    return mix((lo ^ ln) ^ sec[0], sec[1] ^ hi)

# ---------------- full pipeline
import base64 as b64mod
def feature_hash_224(s: bytes, data: bytes, bitmask: int,
                     key_iv: bytes, mode_byte: int = 0) -> str:
    seed = seed_mix_0()
    h1 = hash_35dc0(s, seed)
    h2 = hash_35dc0(data, seed)
    wb = bytearray(81)
    wb[1:9] = struct.pack('<Q', h1)
    wb[9:17] = struct.pack('<Q', h2)
    wb[17:21] = struct.pack('<I', bitmask & 0xffffffff)
    # PKCS#7 pad 81 -> 96 (FUN_0012b0d4: pad = 16 - (len & 0xf) = 15)
    pad = 0x10 - (len(wb) & 0xf)
    padded = bytes(wb) + bytes([pad]) * pad
    exp = expand_key_2a380(key_iv[:32], 256)
    ct = cbc_2ae68(padded, exp, 256, key_iv[32:48])
    out = bytes([3, mode_byte]) + ct
    return b64mod.b64encode(out).decode()

if __name__ == '__main__':
    # FIPS-197 AES-256 KAT
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = encrypt_block_2a97c(pt, expand_key_2a380(k, 256), 256)
    print("AES-256 block:", ct.hex(), "OK" if ct.hex() == "8ea2b7ca516745bfeafc49904b496089" else "FAIL")
    # FIPS-197 AES-128
    k128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ct128 = encrypt_block_2a97c(pt, expand_key_2a380(k128, 128), 128)
    print("AES-128 block:", ct128.hex(), "OK" if ct128.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a" else "FAIL")
    # SP800-38A CBC AES-256 first block
    kc = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pc = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
    cc = cbc_2ae68(pc, expand_key_2a380(kc, 256), 256, iv)
    print("CBC-256 blk1:", cc.hex(), "OK" if cc.hex() == "f58c4c04d6e5f1ba779eabfb5f7bfbd6" else "FAIL")
    print("seed_mix0:", hex(seed_mix_0()))
    # vectors
    cases = [
        (b"feature-hash-seed", bytes([1,2,3,4]), 0, bytes(range(48))),
        (b"", b"", 0, bytes(48)),
        (b"hello", bytes(range(32)), 0x3f, bytes([0xa5]*48)),
        (b"a longer input string for the wyhash main loop path!!", bytes(range(100)), 0xffff, bytes(range(47,-1,-1))),
    ]
    for i, (s, d, bm, kiv) in enumerate(cases):
        print(f"VEC{i}: s={s!r} data={d.hex()} bm={bm:#x} kiv={kiv.hex()}")
        print(f"  h1={hash_35dc0(s, seed_mix_0()):#x} h2={hash_35dc0(d, seed_mix_0()):#x}")
        print(f"  out={feature_hash_224(s, d, bm, kiv)}")

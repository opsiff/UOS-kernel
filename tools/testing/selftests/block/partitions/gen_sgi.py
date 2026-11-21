#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate SGI disk label images covering the interesting sgi.c paths."""
import os, random, struct, sys

S = 512
TOTAL = 65536      # 32 MiB disk
MAGIC = 0x0be5a941
RAID = 0xfd

def label(parts, magic=MAGIC, csum_valid=True, root=0, swap=0):
    sec = bytearray(S)
    struct.pack_into(">I", sec, 0, magic)
    struct.pack_into(">H", sec, 4, root)
    struct.pack_into(">H", sec, 6, swap)
    for i, (blocks, first, ty) in enumerate(parts):
        off = 312 + i * 12
        struct.pack_into(">I", sec, off, blocks)
        struct.pack_into(">I", sec, off + 4, first)
        struct.pack_into(">I", sec, off + 8, ty)
    total = 0
    for i in range(128):
        total = (total + struct.unpack(">I", sec[i*4:i*4+4])[0]) & 0xffffffff
    if csum_valid:
        struct.pack_into(">I", sec, 504, (-total) & 0xffffffff)
    else:
        struct.pack_into(">I", sec, 504, (total ^ 0xdeadbeef) & 0xffffffff)
    return bytes(sec)

def image(sec0, total=TOTAL):
    buf = bytearray(total * S)
    buf[0:S] = sec0
    return bytes(buf)

def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    c["empty"] = image(label([], magic=0))
    c["bad_magic"] = image(label([(4096, 64, 0)], magic=0x0be5a940))
    c["bad_csum"] = image(label([(4096, 64, 0)], csum_valid=False))
    c["one_part"] = image(label([(4096, 64, 0)]))
    c["zero_len"] = image(label([(0, 0, 0)] * 16))
    c["sixteen"] = image(label([(2048 * (i + 1), 64 * (i + 1), 0)
                                for i in range(16)]))
    c["raid"] = image(label([(4096, 64, RAID)]))
    # A partition that runs past the end of the 32 MiB disk image.
    c["beyond_eod"] = image(label([(0xffffffff, 64, 0)]))
    rnd = random.Random(1234)
    for i in range(160):
        parts = [(rnd.randrange(0, 0xffffffff), rnd.randrange(1, 0xffff),
                  rnd.choice([0, 0, 0, RAID, rnd.randrange(256)]))
                 for _ in range(16)]
        magic = rnd.choice([MAGIC, MAGIC, 0])
        csum = rnd.random() > 0.1
        c["fuzz%03d" % i] = image(label(parts, magic=magic, csum_valid=csum))
    for n, sec0 in c.items():
        with open(os.path.join(out, n + ".img"), "wb") as f:
            f.write(sec0)

if __name__ == "__main__":
    main()

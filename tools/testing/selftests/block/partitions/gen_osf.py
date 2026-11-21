#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate OSF/1 disklabel images covering the interesting osf.c paths."""
import os, random, struct, sys

S = 512
MAGIC = 0x82564557
LABEL = 64
TOTAL = 65536      # 32 MiB disk, like gen.py


def disklabel(magic, magic2, nparts, parts, total=TOTAL):
    buf = bytearray(total * S)
    struct.pack_into('<I', buf, LABEL + 0, magic)
    struct.pack_into('<I', buf, LABEL + 132, magic2)
    struct.pack_into('<H', buf, LABEL + 138, nparts)
    for i, (size, offset) in enumerate(parts):
        o = LABEL + 148 + i * 16
        struct.pack_into('<I', buf, o + 0, size)
        struct.pack_into('<I', buf, o + 4, offset)
    return bytes(buf)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    c['empty'] = bytes(TOTAL * S)
    c['bad_magic'] = disklabel(0x11111111, MAGIC, 0, ())
    c['bad_magic2'] = disklabel(MAGIC, 0, 3, ((100, 2048), (200, 4096), (300, 8192)))
    # 19 claimed partitions: rejected before any entry is read, so only the
    # count matters and the 18 slots carry the maximum.
    c['np_too_big'] = disklabel(MAGIC, MAGIC, 19,
                                tuple((i, i * 8) for i in range(1, 19)))
    c['zero_parts'] = disklabel(MAGIC, MAGIC, 0, ())
    c['three'] = disklabel(MAGIC, MAGIC, 3, ((100, 2048), (200, 4096), (300, 8192)))
    # A zero-size first entry still consumes slot 1 (osf.c advances the slot
    # counter over every entry).
    c['zero_gap'] = disklabel(MAGIC, MAGIC, 3, ((0, 2048), (200, 4096), (300, 8192)))
    c['full_18'] = disklabel(MAGIC, MAGIC, 18,
                             tuple((i * 10, i * 64) for i in range(1, 19)))
    rnd = random.Random(4321)
    for i in range(40):
        np = rnd.randrange(0, 22)
        parts = tuple((rnd.randrange(0, 1 << 24), rnd.randrange(0, 1 << 20))
                      for _ in range(min(np, 18)))
        c['fuzz%03d' % i] = disklabel(
            rnd.choice([MAGIC, rnd.randrange(1 << 32)]),
            rnd.choice([MAGIC, rnd.randrange(1 << 32)]), np, parts)
    for name, data in c.items():
        with open(os.path.join(out, name + '.img'), 'wb') as f:
            f.write(data)
    # Sector 0 shorter than 512 bytes: the reader must report the error.
    with open(os.path.join(out, 'truncated.img'), 'wb') as f:
        f.write(bytes(128))
    print('wrote', len(c) + 1, 'images to', out)


if __name__ == '__main__':
    main()

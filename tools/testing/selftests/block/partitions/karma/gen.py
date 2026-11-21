#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate Rio Karma disklabel images covering karma.c paths."""
import os, random, struct, sys

S = 512
TOTAL = 65536      # 32 MiB disk
MAGIC = 0xAB56

def label(parts, magic=MAGIC):
    """parts: list of (p_res, p_fstype, p_offset, p_size) for up to 2 entries."""
    sec = bytearray(S)
    for i, e in enumerate(parts):
        off = 270 + i * 16
        p_res, fstype, p_offset, p_size = e
        struct.pack_into('<I', sec, off + 0, p_res)
        sec[off + 4] = fstype
        struct.pack_into('<I', sec, off + 8, p_offset)
        struct.pack_into('<I', sec, off + 12, p_size)
    struct.pack_into('<H', sec, 510, magic)
    return bytes(sec)

def image(sectors, total=TOTAL):
    buf = bytearray(total * S)
    for idx, data in sectors.items():
        buf[idx*S:idx*S+len(data)] = data
    return bytes(buf)

def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    c['empty'] = image({})
    c['one_part'] = image({0: label([(0, 0x4d, 2048, 4096), (0, 0, 0, 0)])})
    c['two_part'] = image({0: label([(0, 0x4d, 2048, 4096),
                                     (0, 0x4d, 8192, 2048)])})
    c['skip_slot1'] = image({0: label([(0, 0x83, 2048, 4096),
                                       (0, 0x4d, 8192, 2048)])})
    c['zero_size'] = image({0: label([(0, 0x4d, 2048, 0),
                                      (0, 0x4d, 8192, 2048)])})
    c['no_magic'] = image({0: label([(0, 0x4d, 2048, 4096),
                                     (0, 0, 0, 0)], magic=0)})
    c['msdos_magic'] = image({0: label([(0, 0x4d, 2048, 4096),
                                        (0, 0, 0, 0)], magic=0x55aa)})
    c['overflow'] = image({0: label([(0, 0x4d, 0xffffffff, 0xffffffff),
                                     (0, 0, 0, 0)])})
    c['beyond_eod'] = image({0: label([(0, 0x4d, 65000, 4000),
                                       (0, 0, 0, 0)])})
    rnd = random.Random(4242)
    for i in range(160):
        parts = []
        for j in range(2):
            parts.append((rnd.randrange(1 << 32),
                          rnd.choice([0x4d, 0x83, 0x0c, 0, rnd.randrange(256)]),
                          rnd.randrange(0, 80000), rnd.randrange(0, 80000)))
        magic = MAGIC if rnd.random() > 0.1 else rnd.randrange(1 << 16)
        c['fuzz%03d' % i] = image({0: label(parts, magic=magic)})
    for name, data in c.items():
        with open(os.path.join(out, name + '.img'), 'wb') as f:
            f.write(data)
    print('wrote', len(c), 'images to', out)

if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate Macintosh partition map images covering the interesting mac.c paths."""
import os, random, struct, sys

S = 512
TOTAL = 65536      # 32 MiB disk

DRIVER_MAGIC = 0x4552
PART_MAGIC = 0x504d
STATUS_BOOTABLE = 8


def pstring(s, size):
    if isinstance(s, str):
        s = s.encode('latin-1')
    b = bytearray(size)
    b[:len(s)] = s
    return bytes(b)


def part_entry(map_count=1, start=0, count=0, name=b'', ptype=b'',
               status=0, processor=b'', signature=PART_MAGIC):
    e = bytearray(136)
    struct.pack_into('>H', e, 0, signature)
    struct.pack_into('>I', e, 4, map_count)
    struct.pack_into('>I', e, 8, start)
    struct.pack_into('>I', e, 12, count)
    e[16:48] = pstring(name, 32)
    e[48:80] = pstring(ptype, 32)
    struct.pack_into('>I', e, 88, status)
    e[120:136] = pstring(processor, 16)
    return bytes(e)


def driver_desc(block_size=512, signature=DRIVER_MAGIC):
    sec = bytearray(S)
    struct.pack_into('>H', sec, 0, signature)
    struct.pack_into('>H', sec, 2, block_size)
    return bytes(sec)


def image(blocks, total=TOTAL):
    buf = bytearray(total * S)
    for idx, data in blocks.items():
        buf[idx * S:idx * S + len(data)] = data
    return bytes(buf)


# One partition map: driver descriptor in block 0, entry 1 in block 1, and so
# on. mac.c learns the map length from entry 1's map_count field, so pmap()
# patches it to the entry count unless the test sets force_map. block_size
# scales both the entry position (slot * secsize / 512) and the start/count
# conversion (secsize / 512). For block sizes below 512 the parser rejects
# the label before reading any entry, so the placement below only keeps the
# driver descriptor intact.
def pmap(entries, block_size=512, force_map=None, drv_sig=DRIVER_MAGIC):
    blocks = {0: driver_desc(block_size, drv_sig)}
    scale = block_size // S
    if entries:
        e = bytearray(entries[0])
        struct.pack_into('>I', e, 4, len(entries) if force_map is None else force_map)
        entries[0] = bytes(e)
    for i, e in enumerate(entries, start=1):
        blocks[i * max(scale, 1)] = e
    return blocks


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    c['empty'] = image({})
    c['short'] = image({0: bytes(256)})
    c['bad_driver_magic'] = image(pmap([], drv_sig=0x1234))
    c['md_only'] = image({0: driver_desc()})
    c['secsize_768'] = image(pmap([part_entry()], block_size=768))
    c['secsize_256'] = image(pmap([part_entry()], block_size=256))
    c['secsize_1'] = image(pmap([part_entry()], block_size=1))
    c['bad_part_magic'] = image(pmap([part_entry(signature=0x1234)]))
    c['zero_map'] = image(pmap([part_entry()], force_map=0))
    c['map_neg'] = image(pmap([part_entry()], force_map=0xFFFFFFFF))
    c['map_256'] = image(pmap([part_entry()], force_map=256))
    c['one_part'] = image(pmap([part_entry(start=2, count=10, name=b'Macintosh HD',
                                            ptype=b'Apple_HFS', status=STATUS_BOOTABLE)]))
    c['two_parts'] = image(pmap([part_entry(start=2, count=10, ptype=b'Apple_HFS'),
                                 part_entry(start=12, count=8, ptype=b'Apple_Free')]))
    c['raid_flag'] = image(pmap([part_entry(start=1, count=4, ptype=b'Linux_RAID')]))
    c['raid_flag_lower'] = image(pmap([part_entry(start=1, count=4, ptype=b'linux_raid')]))
    c['raid_flag_short'] = image(pmap([part_entry(start=1, count=4, ptype=b'Linux_RAI')]))
    c['raid_flag_nul'] = image(pmap([part_entry(start=1, count=4,
                                                ptype=b'Linux_RAI\x00D')]))
    c['raid_flag_tenth'] = image(pmap([part_entry(start=1, count=4,
                                                  ptype=b'Linux_RAID5')]))
    c['break_mid_map'] = image(pmap([part_entry(start=2, count=10),
                                     part_entry(start=12, count=8),
                                     part_entry(start=20, count=4,
                                                signature=0x9999)]))
    # Blocks 0..3 only: slot 4 read runs past the image and mac.c returns -1.
    c['read_fail_mid'] = image({0: driver_desc(),
                                1: part_entry(map_count=5, start=2, count=10),
                                2: part_entry(start=12, count=8),
                                3: part_entry(start=20, count=4)}, total=4)
    c['zero_size_part'] = image(pmap([part_entry(start=5, count=0),
                                      part_entry(start=7, count=3)]))
    c['secsize_1024'] = image(pmap([part_entry(start=1, count=4, ptype=b'Linux_RAID'),
                                    part_entry(start=5, count=9)],
                                   block_size=1024))
    c['map_255'] = image(pmap([part_entry(map_count=255, start=1, count=1)] +
                              [part_entry(start=1 + 4 * i, count=2)
                               for i in range(1, 255)]))
    c['big_blocks'] = image(pmap([part_entry(start=0xFFFFFFFF, count=0xFFFFFFFF)]))
    c['eod_part'] = image(pmap([part_entry(start=60000, count=100000)]))
    rnd = random.Random(1234)
    for i in range(160):
        block_size = rnd.choice([512, 512, 512, 1024, 2048, 256, 768, 4096])
        map_count = rnd.randrange(0, 300)
        entries = []
        for j in range(min(map_count, 20)):
            entries.append(part_entry(
                signature=rnd.choice([PART_MAGIC, PART_MAGIC, PART_MAGIC,
                                      rnd.randrange(0, 1 << 16)]),
                start=rnd.randrange(0, 1 << 32),
                count=rnd.randrange(0, 1 << 32),
                ptype=rnd.choice([b'Apple_HFS', b'Linux_RAID',
                                  b'Apple_UNIX_SVR2', b'Linux',
                                  b'Linux_swap', b'', b'X' * 32]),
                status=rnd.randrange(0, 1 << 32)))
        if rnd.random() < 0.2:
            entries = []
        blocks = pmap(entries, block_size)
        if rnd.random() < 0.2:
            blocks = {0: driver_desc(block_size, rnd.randrange(0, 1 << 16))}
        c['fuzz%03d' % i] = image(blocks)
    for name, img in c.items():
        with open(os.path.join(out, name + '.img'), 'wb') as f:
            f.write(img)
    print('generated %d images in %s' % (len(c), out))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate SYSV68 (Motorola Delta) images covering the sysv68.c paths.

Layout per block/partitions/sysv68.c: sector 0 is a dkblk0 whose 256-byte
volumeid carries the "MOTOROLA" tag at offset 248 and whose dkconfig holds
the slice table block number (offset 384, big-endian u32) and the slice
entry count (offset 388, big-endian u16). Each slice entry is 8 bytes:
nblocks and blkoff, both big-endian u32. The last slice is the whole disk,
so sysv68.c subtracts one from the count before walking the table.
"""
import os
import random
import struct
import sys

S = 512
TOTAL = 512  # 256 KiB disk: sector 0, slice table area and slack


def volumeid(slccnt, slcblk, mac=b"MOTOROLA"):
    sec = bytearray(S)
    sec[248:256] = mac
    struct.pack_into(">I", sec, 384, slcblk & 0xffffffff)
    struct.pack_into(">H", sec, 388, slccnt & 0xffff)
    return bytes(sec)


def slice_entry(nblocks, blkoff):
    return struct.pack(">II", nblocks & 0xffffffff, blkoff & 0xffffffff)


def table(entries):
    sec = bytearray(S)
    for i, e in enumerate(entries[:64]):
        sec[i * 8:i * 8 + 8] = e
    return bytes(sec)


def image(secs, total=TOTAL):
    buf = bytearray(total * S)
    for idx, data in secs.items():
        buf[idx * S:idx * S + len(data)] = data
    return bytes(buf)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    # No volume id: the parser must report "not ours".
    c["empty"] = image({})
    # One byte off in the tag: still not ours.
    c["bad_magic"] = image({0: volumeid(2, 1, b"MOTOROLX")})
    # Valid tag, zero slices: sysv68.c prints the count minus one, which
    # wraps when it is zero, and registers nothing.
    c["zero_slices"] = image({0: volumeid(0, 0)})
    # Slice table block beyond the end of the image: read error.
    c["table_oob"] = image({0: volumeid(2, TOTAL)})
    # One slice plus the whole-disk entry.
    c["one"] = image({0: volumeid(2, 1),
                      1: table([slice_entry(4096, 2048),
                                slice_entry(0, 0)])})
    # A zero-length slice still consumes a slot number.
    c["zero_size"] = image({0: volumeid(4, 1),
                            1: table([slice_entry(50, 5),
                                      slice_entry(0, 0),
                                      slice_entry(20, 99),
                                      slice_entry(0, 0)])})
    # 63 slices, the maximum one sector can hold after the decrement.
    c["full_table"] = image({0: volumeid(64, 1),
                             1: table([slice_entry(1, i) for i in range(64)])})
    # Count beyond one sector: documented divergence, INFO only.
    c["overflow_table"] = image({0: volumeid(66, 1),
                                 1: table([slice_entry(1, i) for i in range(65)])})
    rnd = random.Random(1234)
    for i in range(160):
        slccnt = rnd.randrange(0, 66)
        slcblk = rnd.randrange(0, TOTAL + 5)
        mac = b"MOTOROLA" if rnd.random() > 0.2 else bytes(rnd.randrange(256) for _ in range(8))
        c["fuzz%03d" % i] = image({0: volumeid(slccnt, slcblk, mac),
                                   1: table([slice_entry(rnd.randrange(0, 1 << 32),
                                                         rnd.randrange(0, 1 << 32))
                                             for _ in range(64)])})
    for name, data in c.items():
        with open(os.path.join(out, name + ".img"), "wb") as f:
            f.write(data)
    print("wrote", len(c), "images to", out)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Reference model of block/partitions/sysv68.c for the differential test.

Independent of the Rust parser: written from the C source, not from the
Rust code, so a bug copied into both sides cannot pass unnoticed (the
mutation check in diff_sysv68.py additionally proves the comparison can
fail).

The walk is capped at the sector boundary (64 entries) because that is
all the data sysv68.c actually reads; the C code walking past the
boundary on slccnt > 64 is the registered divergence, and those images
are informational only in diff_sysv68.py.
"""
import sys

S = 512


def parse(data, limit=256):
    """Mirror sysv68_partition(). Returns (ret, slices, [(slot, from, size)])."""
    if len(data) < S:
        return -1, 0, []
    if data[248:256] != b"MOTOROLA":
        return 0, 0, []
    slccnt = int.from_bytes(data[388:390], "big")
    slcblk = int.from_bytes(data[384:388], "big")
    off = slcblk * S
    if off + S > len(data):
        return -1, 0, []
    tbl = data[off:off + S]
    slices = slccnt - 1
    parts = []
    slot = 1
    for i in range(slices):
        if i >= S // 8:
            break
        if slot == limit:
            break
        nblocks = int.from_bytes(tbl[i * 8:i * 8 + 4], "big")
        if nblocks:
            blkoff = int.from_bytes(tbl[i * 8 + 4:i * 8 + 8], "big")
            parts.append((slot, blkoff, nblocks))
        slot += 1
    return 1, slices, parts


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as f:
        ret, slices, parts = parse(f.read())
    print("ret %d" % ret)
    print("slices %d" % slices)
    for slot, blkoff, nblocks in parts:
        print("p%d %d %d" % (slot, blkoff, nblocks))

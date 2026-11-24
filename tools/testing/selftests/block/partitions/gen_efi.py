#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate GPT disk images covering the interesting efi.c paths.

Each image is a raw 512-byte-sector disk. A <name>.img.case sidecar carries
the non-default capacity/limit/force_gpt/ssz/alt_sector values; the diff
driver runs both parsers with them. The CRC32 is zlib.crc32(), which is the
same Ethernet polynomial with seed ~0 and xorout ~0 as efi_crc32().
"""
import os, random, struct, sys, zlib

S = 512
CAP = 4096          # 2 MiB disks by default
LIMIT = 256

GPT_SIGNATURE = 0x5452415020494645
LINUX_RAID = bytes.fromhex("0f889da1fc053b4da006743f0f84911e")
BASIC_DATA = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")

def crc(buf):
    return zlib.crc32(buf) & 0xffffffff

def header(my_lba, alt_lba, first, last, num, esize, entry_lba, entries,
           entry_crc=None, disk_guid=None, sig=GPT_SIGNATURE,
           header_size=92):
    h = bytearray(S)
    struct.pack_into("<Q", h, 0, sig)
    struct.pack_into("<I", h, 8, 0x00010000)
    struct.pack_into("<I", h, 12, header_size)
    struct.pack_into("<Q", h, 24, my_lba)
    struct.pack_into("<Q", h, 32, alt_lba)
    struct.pack_into("<Q", h, 40, first)
    struct.pack_into("<Q", h, 48, last)
    if disk_guid is not None:
        h[56:72] = disk_guid
    struct.pack_into("<Q", h, 72, entry_lba)
    struct.pack_into("<I", h, 80, num)
    struct.pack_into("<I", h, 84, esize)
    if entry_crc is not None:
        struct.pack_into("<I", h, 88, entry_crc)
    else:
        struct.pack_into("<I", h, 88, crc(entries))
    struct.pack_into("<I", h, 16, crc(bytes(h[:header_size])))
    return bytes(h[:S])

def entry(type_guid, unique, start, end, name="TEST"):
    e = bytearray(128)
    e[0:16] = type_guid
    e[16:32] = unique
    struct.pack_into("<Q", e, 32, start)
    struct.pack_into("<Q", e, 40, end)
    raw = name.encode()
    for i, ch in enumerate(raw[:36]):
        e[56 + 2 * i] = ch
    return bytes(e)

def pmbr(extra=None, sz=0xffffffff):
    m = bytearray(S)
    struct.pack_into("<H", m, 510, 0xaa55)
    m[446 + 4] = 0xee
    struct.pack_into("<I", m, 446 + 8, 1)
    struct.pack_into("<I", m, 446 + 12, sz)
    if extra:
        for i, (os_type, start, size) in enumerate(extra, start=1):
            off = 446 + 16 * i
            m[off + 4] = os_type
            struct.pack_into("<I", m, off + 8, start)
            struct.pack_into("<I", m, off + 12, size)
    return bytes(m)

def dos_mbr():
    m = bytearray(S)
    struct.pack_into("<H", m, 510, 0xaa55)
    m[446 + 4] = 0x83
    struct.pack_into("<I", m, 446 + 8, 1)
    return bytes(m)

def mk(cap, blocks, ssz=512):
    buf = bytearray(cap * S)
    for s, b in blocks.items():
        buf[s * S:(s + 1) * S] = b
    return bytes(buf)

def put(out, name, img, case=None, cap=CAP, ssz=512):
    with open(os.path.join(out, name + ".img"), "wb") as f:
        f.write(img)
    if case is not None:
        with open(os.path.join(out, name + ".img.case"), "w") as f:
            f.write(" ".join(str(x) for x in case) + "\n")

def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}

    def add(name, img, case=None, cap=CAP, ssz=512):
        c[(name, cap, ssz)] = (img, case)

    # scale for a 4096-byte logical block device: header LBA 1 lives at
    # sector 8, entries at LBA 2 (sector 16), alternate at the last LBA.
    def ssz4096_layout(parts, cap=CAP, **kw):
        last = cap * S // 4096 - 1
        ents = b"".join(parts)
        return {
            8: header(1, last, 34, last - 1, len(parts), 128, 2, ents, **kw),
            16: ents,
            last * 8: header(last, 1, 34, last - 1, len(parts), 128, 2, ents, **kw),
        }

    # 1: no MBR at all.
    add("empty", mk(CAP, {}))
    # 2: a DOS MBR, not a protective one.
    add("dos_mbr", mk(CAP, {0: dos_mbr()}))
    # 3: protective MBR with no GPT behind it.
    add("pmbr_only", mk(CAP, {0: pmbr()}))
    # 4: well-formed GPT with two partitions, one RAID.
    ents = b"".join([
        entry(BASIC_DATA, bytes.fromhex("00112233445566778899aabbccddeeff"), 2048, 4095, "root"),
        entry(LINUX_RAID, bytes.fromhex("ffeeddccbbaa99887766554433221100"), 4096, 8191, "raid!"),
    ])
    last = CAP - 1
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 2, 128, 2, ents),
        2: ents,
        last: header(last, 1, 34, last - 1, 2, 128, 2, ents),
    }
    add("basic", mk(CAP, blocks))
    # 5: hybrid MBR, still recognised.
    blocks = dict(blocks)
    blocks[0] = pmbr(extra=[(0x83, 2048, 2048)])
    add("hybrid", mk(CAP, blocks))
    # 6: bad GPT signature.
    ents = entry(BASIC_DATA, bytes(16), 2048, 4095)
    add("bad_sig", mk(CAP, {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents, sig=GPT_SIGNATURE ^ 1),
        2: ents,
    }))
    # 7: corrupted primary header CRC, valid alternate.
    good = header(1, last, 34, last - 1, 1, 128, 2, ents)
    bad = bytearray(good)
    bad[16] ^= 0xff
    blocks = {
        0: pmbr(),
        1: bytes(bad),
        2: ents,
        last: good,
    }
    add("badpri_goodalt", mk(CAP, blocks))
    # Same layout, run with gpt force so the alternate is used.
    put(out, "badpri_goodalt_force", mk(CAP, blocks),
        ("capacity", CAP, "limit", LIMIT, "force_gpt", 1), cap=CAP)
    # Both headers corrupt, even with force.
    blocks = {
        0: pmbr(),
        1: bytes(bad),
        2: ents,
        last: bytes(bad),
    }
    put(out, "both_bad_force", mk(CAP, blocks),
        ("capacity", CAP, "limit", LIMIT, "force_gpt", 1), cap=CAP)
    # 8: valid primary, corrupt alternate.
    altbad = bytearray(good)
    altbad[16] ^= 0x0f
    add("goodpri_badalt", mk(CAP, {
        0: pmbr(),
        1: good,
        2: ents,
        last: bytes(altbad),
    }))
    # 9: primary and alternate disagree on the usable range.
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents),
        2: ents,
        last: header(last, 1, 40, last - 1, 1, 128, 2, ents),
    }
    add("both_mismatch", mk(CAP, blocks))
    # 10: entry beyond end of disk.
    ents2 = entry(BASIC_DATA, bytes(16), CAP - 2, CAP + 100)
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents2),
        2: ents2,
        last: header(last, 1, 34, last - 1, 1, 128, 2, ents2),
    }
    add("entry_beyond_eod", mk(CAP, blocks))
    # 11: zeroed partition type GUID.
    ents3 = entry(bytes(16), bytes(16), 2048, 4095)
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents3),
        2: ents3,
        last: header(last, 1, 34, last - 1, 1, 128, 2, ents3),
    }
    add("entry_null_type", mk(CAP, blocks))
    # 12: utf16 name with unprintable characters.
    e = bytearray(entry(BASIC_DATA, bytes(16), 2048, 4095, "A"))
    e[56 + 2 * 0] = 0x01      # becomes '!'
    e[56 + 2 * 1] = 0x41      # 'A'
    e[56 + 2 * 2] = 0x7f      # becomes '!'
    e[56 + 2 * 3] = 0x00      # string end
    ents4 = bytes(e)
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents4),
        2: ents4,
        last: header(last, 1, 34, last - 1, 1, 128, 2, ents4),
    }
    add("utf16_names", mk(CAP, blocks))
    # 13: wrong entry size.
    ents5 = entry(BASIC_DATA, bytes(16), 2048, 4095)
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 127, 2, ents5),
        2: ents5,
    }
    add("bad_esize", mk(CAP, blocks))
    # 14: header too small and too large.
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents5, header_size=91),
        2: ents5,
    }
    add("hdr_too_small", mk(CAP, blocks))
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents5, header_size=513),
        2: ents5,
    }
    add("hdr_too_big", mk(CAP, blocks))
    # 15: zero partition entries.
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 0, 128, 2, b""),
    }
    add("num_zero", mk(CAP, blocks))
    # 16: entry array truncated by the device end (capacity 2 puts the
    # entry LBA past the last readdable header LBA).
    ents6 = entry(BASIC_DATA, bytes(16), 2048, 4095)
    blocks = {
        0: pmbr(),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents6),
    }
    put(out, "entries_trunc", mk(CAP, blocks),
        ("capacity", 2), cap=CAP)
    # 17: many entries, limited by state->limit.
    many = [entry(BASIC_DATA, bytes([i & 0xff]) * 16, 2048 + i * 8, 2048 + i * 8 + 4)
            for i in range(300)]
    manyb = b"".join(many)
    big = CAP * 8
    blocks = {
        0: pmbr(),
        1: header(1, big - 1, 34, big - 2, 300, 128, 2, manyb),
        2: manyb,
        (big - 1): header(big - 1, 1, 34, big - 2, 300, 128, 2, manyb),
    }
    add("many", mk(CAP * 8, blocks), cap=CAP * 8)
    put(out, "many_limit8", mk(CAP * 8, blocks),
        ("capacity", CAP * 8, "limit", 8), cap=CAP * 8)
    # 18: 4096-byte logical blocks.
    ents7 = entry(BASIC_DATA, bytes(16), 34, 100)
    blocks = ssz4096_layout([ents7])
    blocks[0] = pmbr()
    put(out, "ssz4096", mk(CAP, blocks),
        ("capacity", CAP, "limit", LIMIT, "force_gpt", 0, "ssz", 4096),
        cap=CAP)
    # 19: alternate GPT at a non-standard location via the fops callback.
    ents8 = entry(BASIC_DATA, bytes(16), 2048, 4095)
    blocks = {
        0: pmbr(),
        1: bytes(bad),
        2: ents8,
        100: header(100, last, 34, last - 1, 1, 128, 2, ents8),
    }
    put(out, "alt_fops", mk(CAP, blocks),
        ("capacity", CAP, "limit", LIMIT, "force_gpt", 1, "alt_sector", 100),
        cap=CAP)
    # 20: protective MBR whose size field disagrees with the disk (only a
    # pr_debug, must not change the result).
    ents9 = entry(BASIC_DATA, bytes(16), 2048, 4095)
    blocks = {
        0: pmbr(sz=CAP - 2),
        1: header(1, last, 34, last - 1, 1, 128, 2, ents9),
        2: ents9,
        last: header(last, 1, 34, last - 1, 1, 128, 2, ents9),
    }
    add("pmbr_sz_mismatch", mk(CAP, blocks))

    # Fuzzing: random protective MBs with random header/entry contents and
    # random corruption, seeded for reproducibility.
    rnd = random.Random(1234)
    for i in range(120):
        nparts = rnd.randrange(0, 6)
        parts = []
        for j in range(nparts):
            type_guid = rnd.choice([BASIC_DATA, LINUX_RAID,
                                    bytes(rnd.randrange(256) for _ in range(16)),
                                    bytes(16)])
            unique = bytes(rnd.randrange(256) for _ in range(16))
            start = rnd.randrange(0, CAP + 50)
            end = rnd.randrange(start, CAP + 50) if rnd.random() > 0.2 else rnd.randrange(0, start + 1)
            name = "".join(chr(rnd.randrange(1, 128)) for _ in range(rnd.randrange(0, 12)))
            parts.append(entry(type_guid, unique, start, end, name))
        ents = b"".join(parts)
        blocks = {
            0: pmbr(extra=[(0x83, 2048, 2048)] if rnd.random() > 0.7 else None,
                    sz=rnd.choice([0xffffffff, CAP - 1, CAP - 2, 0])),
        }
        if rnd.random() > 0.3:
            blocks[1] = header(1, last, 34, last - 1, len(parts), 128, 2, ents)
            if rnd.random() > 0.3:
                blocks[2] = ents
        if rnd.random() > 0.4:
            blocks[last] = header(last, 1, 34, last - 1, len(parts), 128, 2, ents)
        if 1 in blocks and rnd.random() > 0.85:
            b = bytearray(blocks[1])
            b[rnd.randrange(0, 92)] ^= 1 << rnd.randrange(8)
            blocks[1] = bytes(b)
        if rnd.random() > 0.9:
            b = bytearray(blocks[0])
            b[rnd.randrange(0, 512)] ^= 1 << rnd.randrange(8)
            blocks[0] = bytes(b)
        add("fuzz%03d" % i, mk(CAP, blocks))

    for (name, cap, ssz), (img, case) in c.items():
        put(out, name, img, case, cap=cap, ssz=ssz)

if __name__ == "__main__":
    main()

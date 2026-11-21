#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate Sun disklabel images covering the interesting sun.c paths."""
import os, random, struct, sys

S = 512
TOTAL = 65536      # 32 MiB disk

MAGIC = 0xDABE
SANITY = 0x600DDEEE
INFO = b"SUNOS disklabel differential test image"
assert len(INFO) <= 128


def label(version=1, sanity=SANITY, nparts=None, parts=None, infos=None,
          ntrks=16, nsect=63, magic=MAGIC, csum_ok=True):
    sec = bytearray(S)
    sec[0:len(INFO)] = INFO
    struct.pack_into('>I', sec, 128, version)        # vtoc.version
    nv = len(parts) if parts else 0
    if nparts is not None:
        nv = nparts
    struct.pack_into('>H', sec, 140, nv)             # vtoc.nparts
    for i, (pid, pflags) in enumerate(infos or []):
        struct.pack_into('>H', sec, 142 + i * 4, pid)
        struct.pack_into('>H', sec, 142 + i * 4 + 2, pflags)
    struct.pack_into('>I', sec, 188, sanity)         # vtoc.sanity
    struct.pack_into('>H', sec, 436, ntrks)          # ntrks
    struct.pack_into('>H', sec, 438, nsect)          # nsect
    for i, (cyl, ns) in enumerate(parts or []):
        struct.pack_into('>I', sec, 444 + i * 8, cyl)
        struct.pack_into('>I', sec, 444 + i * 8 + 4, ns)
    struct.pack_into('>H', sec, 508, magic)          # magic
    csum = 0
    for i in range(S // 2):
        csum ^= struct.unpack('>H', sec[i * 2:i * 2 + 2])[0]
    if csum_ok:
        struct.pack_into('>H', sec, 510, csum)       # make the xor zero
    else:
        struct.pack_into('>H', sec, 510, csum ^ 0xFFFF)
    # Never carry the MBR signature: the kernel would hand the disk to the
    # msdos parser and never reach sun_partition. Flipping a csum bit turns a
    # would-be-valid label into a bad-csum one, which only shifts the image
    # from the valid corpus to the csum-failure corpus.
    if sec[510] == 0x55 and sec[511] == 0xAA:
        sec[510] ^= 0x01
    return bytes(sec)


def image(sectors, total=TOTAL):
    buf = bytearray(total * S)
    for idx, data in sectors.items():
        buf[idx * S:idx * S + len(data)] = data
    return bytes(buf)


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    c['empty'] = image({})
    c['magic_only'] = image({0: label()})
    c['one_part'] = image({0: label(parts=[(0, 100)])})
    c['eight_parts'] = image({0: label(parts=[(0, 100), (1, 0), (2, 200),
                                              (3, 0), (4, 300), (5, 400),
                                              (6, 0), (7, 500)])})
    c['vtoc_valid'] = image({0: label(nparts=3, parts=[(1, 100), (2, 200), (3, 300)],
                                      infos=[(0x83, 0), (0xfd, 0), (5, 0)])})
    c['vtoc_zero_nparts'] = image({0: label(nparts=0, parts=[])})
    c['invalid_version'] = image({0: label(version=2, parts=[(0, 100), (1, 200),
                                                             (2, 300), (3, 400),
                                                             (4, 500), (5, 600),
                                                             (6, 700), (7, 800)])})
    c['sanity_missing'] = image({0: label(sanity=0, parts=[(0, 100)])})
    # All-zero VTOC (old Linux-Sun labels) with populated entries: the
    # fallback keeps reading through the VTOC path, so the infos flags apply.
    c['old_linux_sun'] = image({0: label(version=0, sanity=0, nparts=0,
                                         parts=[(0, 100), (1, 0), (2, 200), (3, 300),
                                                (4, 0), (5, 400), (6, 500), (7, 600)],
                                         infos=[(0x83, 0), (0xfd, 0), (5, 0), (0, 0),
                                                (0, 0), (0xfd, 0), (5, 0), (0, 0)])})
    # Valid VTOC with more than 8 entries: rejected, all 8 plain entries are
    # read and the infos flags must NOT apply.
    c['vtoc_nparts9'] = image({0: label(nparts=9, parts=[(0, 100), (1, 200), (2, 300), (3, 400),
                                                         (4, 500), (5, 600), (6, 700), (7, 800)],
                                        infos=[(0xfd, 0)] * 8)})
    c['bad_csum'] = image({0: label(parts=[(0, 100)], csum_ok=False)})
    c['bad_magic'] = image({0: label(magic=0x1234)})
    c['big_geom'] = image({0: label(ntrks=65535, nsect=255, parts=[(1, 100)])})
    c['eod_part'] = image({0: label(parts=[(60000, 100000)])})
    c['cyl_beyond'] = image({0: label(parts=[(0xffffffff, 100)])})
    rnd = random.Random(1234)
    for i in range(160):
        nparts = rnd.randrange(0, 9)
        parts = [(rnd.randrange(0, 100000), rnd.randrange(0, 100000))
                 for _ in range(nparts)]
        infos = [(rnd.choice([0x83, 0xfd, 5, 0, 1, 0x82]), 0) for _ in range(nparts)]
        ver = rnd.choice([1, 2, 0, 1])
        san = rnd.choice([SANITY, 0, rnd.randrange(0, 1 << 32)])
        c['fuzz%03d' % i] = image({0: label(version=ver, sanity=san,
                                            nparts=nparts, parts=parts,
                                            infos=infos,
                                            ntrks=rnd.randrange(0, 256),
                                            nsect=rnd.randrange(0, 256),
                                            csum_ok=rnd.random() > 0.1)})
    for name, data in c.items():
        with open(os.path.join(out, name + '.img'), 'wb') as f:
            f.write(data)
    print('wrote', len(c), 'images to', out)


if __name__ == '__main__':
    main()

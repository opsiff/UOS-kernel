#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate IBM DASD disk label images covering the interesting ibm.c paths.

Field offsets follow the struct definitions inside
arch/s390/include/uapi/asm/vtoc.h (verified by layout_probe.sh in the smoke
trail) and the constants in block/partitions/ibm_rust.rs. On-disk strings are
EBCDIC, so the generator encodes them with the ASCEBC table script-extracted
from arch/s390/kernel/ebcdic.c.
"""
import os, random, struct, sys

from ebcdic_tables import ASCEBC

S = 512
TOTAL = 64          # default image size in sectors

# struct vtoc_volume_label_cdl: volid at 8, vtoc (cchhb) at 15.
CDL_VOLID = 8
CDL_VTOC = 15
# struct vtoc_volume_label_ldl: volid at 4, ldl_version at 79,
# formatted_blocks at 80.
LDL_VOLID = 4
LDL_VERSION = 79
LDL_FORMATTED = 80
# struct vtoc_cms_label: block_size at 12, block_count at 28, disk_offset
# at 52.
CMS_BLOCK_SIZE = 12
CMS_BLOCK_COUNT = 28
CMS_DISK_OFFSET = 52
# struct vtoc_format1_label: DS1FMTID at 44, DS1EXT1 at 105 (typeind 105,
# seqno 106, llimit 107, ulimit 111).
F1_FMTID = 44
F1_LLIMIT = 107
F1_ULIMIT = 111


def eb(s):
    """ASCII string to EBCDIC bytes via the extracted ASCEBC table."""
    if isinstance(s, str):
        s = s.encode('ascii', 'replace')
    return bytes(ASCEBC[b] for b in s)


def new_image(total=TOTAL):
    return bytearray(total * S)


def put_cdl(img, sector, volid=b'LINUX1', vtoc=(0, 0, 1)):
    sec = bytearray(img[sector * S:(sector + 1) * S])
    sec[0:4] = eb('VOL1')
    sec[CDL_VOLID:CDL_VOLID + 6] = eb(volid[:6].ljust(6, b' '))
    struct.pack_into('>HHB', sec, CDL_VTOC, vtoc[0], vtoc[1], vtoc[2])
    img[sector * S:(sector + 1) * S] = bytes(sec)


def put_ldl(img, sector, volid=b'LINUX1', version=0xf2, formatted=64):
    sec = bytearray(img[sector * S:(sector + 1) * S])
    sec[0:4] = eb('LNX1')
    sec[LDL_VOLID:LDL_VOLID + 6] = eb(volid[:6].ljust(6, b' '))
    sec[LDL_VERSION] = version
    struct.pack_into('>Q', sec, LDL_FORMATTED, formatted & 0xffffffffffffffff)
    img[sector * S:(sector + 1) * S] = bytes(sec)


def put_cms(img, sector, volid=b'LINUX1', block_size=512, disk_offset=0,
            block_count=64):
    sec = bytearray(img[sector * S:(sector + 1) * S])
    sec[0:4] = eb('CMS1')
    sec[4:10] = eb(volid[:6].ljust(6, b' '))
    struct.pack_into('>I', sec, CMS_BLOCK_SIZE, block_size & 0xffffffff)
    struct.pack_into('>I', sec, CMS_BLOCK_COUNT, block_count & 0xffffffff)
    struct.pack_into('>I', sec, CMS_DISK_OFFSET, disk_offset & 0xffffffff)
    img[sector * S:(sector + 1) * S] = bytes(sec)


def put_f1(img, sector, fmtid, llimit=(0, 0), ulimit=(0, 0)):
    """One formatN label; fmtid is the ASCII digit, encoded EBCDIC."""
    img[sector * S + F1_FMTID] = ASCEBC[ord(fmtid)]
    struct.pack_into('>HH', img, sector * S + F1_LLIMIT,
                     llimit[0] & 0xffff, llimit[1] & 0xffff)
    struct.pack_into('>HH', img, sector * S + F1_ULIMIT,
                     ulimit[0] & 0xffff, ulimit[1] & 0xffff)


def case(name, img, **kw):
    """Write an image and its sidecar; kw keys are the diff-sidecar tokens."""
    return (name, img, kw)


def emit(out, cases):
    os.makedirs(out, exist_ok=True)
    for name, img, kw in cases:
        with open(os.path.join(out, name), 'wb') as f:
            f.write(bytes(img))
        toks = []
        if kw:
            # order matters: diff_ibm.py maps tokens to fixed argv slots
            for t in ('capacity', 'limit', 'blocksize', 'nr_sectors',
                      'heads', 'sectors', 'cylinders'):
                if t in kw:
                    toks += [t, str(kw[t])]
            if 'info' in kw:
                toks += ['info'] + [str(v) for v in kw['info']]
            with open(os.path.join(out, name + '.case'), 'w') as f:
                f.write(' '.join(toks) + '\n')


def info(cu, dev, label_block, format_, type4='ECKD', kind4=0, fn_rc=0,
         getgeo_rc=0):
    return [cu, dev, label_block, format_, type4, kind4, fn_rc, getgeo_rc]


def named():
    c = []
    # Read failures on the three no-info probe sectors.
    c.append(case('tiny.img', new_image(0)))
    # All three probe sectors unlabelled: not ours.
    c.append(case('blank.img', new_image()))
    # CDL label at sector 1 with a two-partition format1 chain at sector 2.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '1', (0, 0), (0, 0))
    put_f1(img, 3, '1', (0, 1), (0, 1))
    c.append(case('vol1_basic.img', img))
    # FMT4/FMT5/FMT7/FMT9 are skipped, then a part, then EOD.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '4')
    put_f1(img, 3, '5')
    put_f1(img, 4, '7')
    put_f1(img, 5, '9')
    put_f1(img, 6, '1', (0, 0), (0, 2))
    c.append(case('vol1_skip.img', img, capacity=7))
    # FMT8 is valid too.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '8', (0, 0), (0, 3))
    c.append(case('vol1_fmt8.img', img))
    # FMT2 breaks the walk; earlier parts stay.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '1', (0, 0), (0, 0))
    put_f1(img, 3, '2')
    c.append(case('vol1_fmt2.img', img))
    # First chain read fails: header and newline only, ret -1.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 100))
    c.append(case('vol1_readfail.img', img))
    # Chain read fails after one skipped label: ret -1.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '4')
    c.append(case('vol1_skipfail.img', img, capacity=3))
    # counter >= limit breaks before the next part.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    for i in range(10):
        put_f1(img, 2 + i, '1', (0, i), (0, i))
    c.append(case('vol1_limit.img', img, limit=3))
    c.append(case('vol1_limit1.img', img, limit=1))
    # Large CCHH values exercise the 28-bit cylinder decode.
    img = new_image()
    put_cdl(img, 1, b'MYVOL1', (0, 0, 1))
    put_f1(img, 2, '1', (0x7fff, 0xfff0), (0x7fff, 0xffff))
    c.append(case('vol1_bigcchh.img', img, heads=255, sectors=255))
    # LDL large-volume (0xf2) path.
    img = new_image()
    put_ldl(img, 1, b'LNXVOL', 0xf2, 100)
    c.append(case('lnx1_f2.img', img))
    # LDL without large-volume support, geo_size == nr_sectors.
    img = new_image()
    put_ldl(img, 1, b'LNXVOL', 0x00, 0)
    c.append(case('lnx1_geomatch.img', img, nr_sectors=10 * 15 * 63,
                  heads=15, sectors=63, cylinders=10))
    # geo_size != nr_sectors without info: header plus newline, no part.
    c.append(case('lnx1_geomis_noinfo.img', img, nr_sectors=100,
                  heads=15, sectors=63, cylinders=10))
    # ECKD device: size clipped to geo_size when geo_size < size.
    c.append(case('lnx1_geomis_eckd_small.img', img, nr_sectors=10000,
                  heads=15, sectors=63, cylinders=10,
                  info=info(0x1401, 0x3380, 1, 2)))
    # ECKD device: geo_size > size keeps nr_sectors.
    c.append(case('lnx1_geomis_eckd_big.img', img, nr_sectors=100,
                  heads=15, sectors=63, cylinders=100,
                  info=info(0x1401, 0x3380, 1, 2)))
    # Non-ECKD device: size stays nr_sectors.
    c.append(case('lnx1_geomis_diag.img', img, nr_sectors=100,
                  heads=15, sectors=63, cylinders=10,
                  info=info(0x1401, 0x3380, 1, 2, type4='DIAG')))
    # ECKD kind byte: the byte after type[3] is non-zero, so strcmp fails.
    c.append(case('lnx1_geomis_eckd4.img', img, nr_sectors=10000,
                  heads=15, sectors=63, cylinders=10,
                  info=info(0x1401, 0x3380, 1, 2, kind4=0x42)))
    # int overflow in geo_size: 0xffff * 0xff * 0xff = 4261413375 wraps
    # to -33553921, so nr_sectors equal to the unwrapped product takes the
    # mismatch early return only when the wrap happened. The case fails if
    # either side widens the product to 64 bits.
    c.append(case('lnx1_geowrap.img', img, nr_sectors=4261413375,
                  heads=255, sectors=255, cylinders=0xffff))
    # CMS label at sector 1: partition starts in block 2.
    img = new_image()
    put_cms(img, 1, b'CMSVOL', 512, 0, 100)
    c.append(case('cms1_s1.img', img))
    # CMS label found at a later probe sector: offset = labelsect + 1.
    img = new_image()
    put_cms(img, 2, b'CMSVOL', 512, 0, 100)
    c.append(case('cms1_s2.img', img))
    # Reserved minidisk (MDSK).
    img = new_image()
    put_cms(img, 1, b'CMSVOL', 512, 4, 100)
    c.append(case('cms1_mdsk.img', img))
    # 4K block size scales secperblk.
    img = new_image()
    put_cms(img, 1, b'CMSVOL', 4096, 0, 100)
    c.append(case('cms1_4k.img', img))
    # Negative block size after the u32 to int conversion.
    img = new_image()
    put_cms(img, 1, b'CMSVOL', 0x80000000, 0, 100)
    c.append(case('cms1_negbs.img', img))
    # block_count wrap: (block_count - 1) * secperblk in unsigned int.
    img = new_image()
    put_cms(img, 1, b'CMSVOL', 512, 0xffffffff, 0)
    c.append(case('cms1_mdskwrap.img', img))
    # Info path, special 9336 device: the label sits at label_block itself.
    img = new_image()
    put_cdl(img, 7, b'INFVOL', (0, 0, 1))
    put_f1(img, 8, '1', (0, 0), (0, 0))
    c.append(case('info_9336.img', img,
                  info=info(0x6310, 0x9336, 7, 2)))
    # Special 3370 device, same rule.
    c.append(case('info_3370.img', img,
                  info=info(0x3880, 0x3370, 7, 2)))
    # Non-special device: testsect = label_block * (blocksize >> 9).
    img = new_image()
    put_cdl(img, 24, b'INFVOL', (0, 0, 1))
    put_f1(img, 25, '1', (0, 0), (0, 0))
    c.append(case('info_scale.img', img, blocksize=4096,
                  info=info(0x1401, 0x3380, 3, 2)))
    # label_block * (blocksize >> 9) wraps in unsigned int: the product
    # of 0x20000001 and 8 is 8 wrapped but 0x1000000008 unwrapped, so only
    # the wrapping interpretation finds the label at sector 8.
    img = new_image()
    put_cdl(img, 8, b'INFVOL', (0, 0, 1))
    put_f1(img, 9, '1', (0, 0), (0, 0))
    c.append(case('info_labelwrap.img', img, blocksize=4096,
                  info=info(0x1401, 0x3380, 0x20000001, 1)))
    # fn() failure drops the info. The label sits at sector 2: with the
    # info kept, label_block 1 probes only sector 1 and the disk is merely
    # claimed; with the info dropped, the no-info probe list reaches
    # sector 2 and parses the label. The pair fails if fn() failure does
    # not actually drop the info.
    img = new_image()
    put_cdl(img, 2, b'MYVOL1', (0, 0, 1))
    put_f1(img, 3, '1', (0, 0), (0, 0))
    c.append(case('info_fnrc.img', img,
                  info=info(0x1401, 0x3380, 1, 2, fn_rc=1)))
    c.append(case('info_fnok.img', img,
                  info=info(0x1401, 0x3380, 1, 2, fn_rc=0)))
    # getgeo failure: nothing runs.
    c.append(case('info_getgeo.img', img,
                  info=info(0x1401, 0x3380, 1, 2, getgeo_rc=1)))
    # Backward compatibility: claimed DASD without a label, LDL format.
    img = new_image()
    c.append(case('nonl.img', img, nr_sectors=100,
                  info=info(0x1401, 0x3380, 2, 1)))
    # Same, but the offset wraps: label_block = 0xffffffff.
    c.append(case('nonl_wrap.img', img, nr_sectors=100,
                  info=info(0x1401, 0x3380, 0xffffffff, 1)))
    # Claimed DASD without a label, CDL format: no output beyond claim.
    c.append(case('nonl_cdl.img', img, nr_sectors=100,
                  info=info(0x1401, 0x3380, 2, 2)))
    # Non-DASD disk: no label, no info: not ours.
    c.append(case('none.img', new_image(), nr_sectors=100))
    # 4K-block no-info probing: testsect = 1, 8, 16.
    img = new_image()
    put_cdl(img, 16, b'BS4K01', (0, 0, 1))
    put_f1(img, 17, '1', (0, 0), (0, 0))
    c.append(case('bs4k_s16.img', img, blocksize=4096))
    # Volume ids sweep the EBCDIC table corners.
    for i, vid in enumerate([b'ABCDEF', b'123456', b'      ', b'\x00\x00\x00\x00\x00\x00',
                             bytes([0xc1, 0xd3, 0xe2, 0xf1, 0x40, 0x5c])]):
        img = new_image()
        put_cdl(img, 1, vid, (0, 0, 1))
        put_f1(img, 2, '1', (0, 0), (0, 0))
        c.append(case('volid_%d.img' % i, img))
    return c


def fuzz():
    rnd = random.Random(20261123)
    c = []
    for i in range(120):
        total = rnd.choice([0, 1, 2, 3, 4, 8, 16, 32, 64, 128])
        img = new_image(total)
        kw = {}
        blocksize = rnd.choice([512, 512, 512, 1024, 2048, 4096])
        kw['blocksize'] = blocksize
        kw['capacity'] = rnd.choice([total, total, total, max(0, total - 1),
                                     total + 5])
        kw['limit'] = rnd.choice([256, 256, 256, 1, 2, 5])
        kw['heads'] = rnd.choice([15, 15, 64, 255, 1])
        kw['sectors'] = rnd.choice([63, 63, 32, 255, 1])
        kw['cylinders'] = rnd.choice([0, 10, 0xffff])
        kw['nr_sectors'] = rnd.choice([kw['capacity'], 0, 1, 100,
                                       0xffffffff, 0xffffffffffffffff])
        kind = rnd.choice(['vol1', 'lnx1', 'cms1', 'vol1', 'lnx1', 'cms1',
                           'none', 'garbage'])
        if kind == 'vol1' and total > 2:
            ls = rnd.randrange(1, min(8, total - 1))
            put_cdl(img, ls, bytes(rnd.randrange(256) for _ in range(6)),
                    (rnd.randrange(0x10000), rnd.randrange(0x10000),
                     rnd.randrange(256)))
            for s in range(ls + 1, min(total, ls + 8)):
                fmt = rnd.choice(['1', '1', '1', '8', '4', '5', '7', '9',
                                  '2', '3'])
                put_f1(img, s, fmt,
                       (rnd.randrange(0x10000), rnd.randrange(0x10000)),
                       (rnd.randrange(0x10000), rnd.randrange(0x10000)))
        elif kind == 'lnx1' and total > 1:
            ls = rnd.randrange(1, min(8, total))
            put_ldl(img, ls, bytes(rnd.randrange(256) for _ in range(6)),
                    rnd.choice([0xf2, 0x00, 0xf1, 0xff]),
                    rnd.randrange(0x10000000000000000))
        elif kind == 'cms1' and total > 1:
            ls = rnd.randrange(1, min(8, total))
            put_cms(img, ls, bytes(rnd.randrange(256) for _ in range(6)),
                    rnd.choice([512, 1024, 4096, 0x80000000,
                                rnd.randrange(0x100000000)]),
                    rnd.choice([0, 0, 0, 1, 4, 0xffffffff]),
                    rnd.randrange(0x100000000))
        elif kind == 'garbage' and total > 1:
            for s in range(min(total, 8)):
                off = s * S
                for j in range(rnd.randrange(0, S + 1)):
                    img[off + j] = rnd.randrange(256)
        if rnd.random() < 0.35 and total > 0:
            cu = rnd.choice([0x1401, 0x6310, 0x3880, 0x0000, 0xffff])
            dev = rnd.choice([0x3380, 0x9336, 0x3370, 0x0000, 0xffff])
            kw['info'] = info(cu, dev, rnd.randrange(0x100000000),
                              rnd.choice([0, 1, 2]),
                              rnd.choice(['ECKD', 'DIAG', 'FBAX', 'none']),
                              rnd.randrange(256),
                              rnd.choice([0, 0, 0, 1]),
                              rnd.choice([0, 0, 1]))
        c.append(case('fuzz_%03d.img' % i, img, **kw))
    return c


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else 'ibm-imgs'
    emit(out, named() + fuzz())
    print('wrote %d images to %s' % (len(named()) + len(fuzz()), out))


if __name__ == '__main__':
    main()

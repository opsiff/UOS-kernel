#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate AIX LVM label images covering the interesting aix.c paths.

Field offsets follow the struct definitions inside block/partitions/aix.c:
lvm_rec (sector 7), vgda, the lvd array (vgda_sector + 1), the lvname array
(vgda_sector + vgda_len - 33) and pvd (vgda_sector + 17). Every generated
name is NUL-terminated within its 64 bytes: aix.c prints names with "%s",
which over-reads on unterminated names, so unterminated names are excluded
from the corpus (the Rust parser bounds the read there instead).
"""
import os, random, struct, sys

S = 512
TOTAL = 512          # default image size in sectors

# struct lvm_rec field offsets inside sector 7
VGDA_LEN = 24
VGDA_PSN = 28
PP_SIZE = 46
VERSION = 60
# struct vgda
NUMLVS = 24
# struct lvd (32 bytes per entry)
LVD_NUM_LPS = 14
# struct pvd
PP_COUNT = 16
PSN_PART1 = 20
PPE_BASE = 32
# struct ppe (32 bytes per entry)
PPE_LV_IX = 0
PPE_LP_IX = 6

STD_VGDA = 8
STD_VGDA_LEN = 210
STD_LVN = STD_VGDA + STD_VGDA_LEN - 33
STD_PVD = STD_VGDA + 17


def new_image(total=TOTAL):
    return bytearray(total * S)


def put_lvm_rec(img, version=1, pp_size=16, vgda_len=STD_VGDA_LEN,
                vgda_psn=STD_VGDA):
    sec = bytearray(img[7 * S:8 * S])
    struct.pack_into('>I', sec, VGDA_LEN, vgda_len)
    struct.pack_into('>I', sec, VGDA_PSN, vgda_psn)
    struct.pack_into('>H', sec, PP_SIZE, pp_size)
    struct.pack_into('>H', sec, VERSION, version)
    img[7 * S:8 * S] = bytes(sec)


def put_vgda(img, numlvs, at=STD_VGDA):
    struct.pack_into('>H', img, at * S + NUMLVS, numlvs & 0xffff)


def put_lvd(img, entries, at=STD_VGDA + 1):
    for i, num_lps in enumerate(entries):
        struct.pack_into('>H', img, at * S + i * 32 + LVD_NUM_LPS,
                         num_lps & 0xffff)


def mkname(tag, nul=8):
    """One 64-byte lvname with a NUL forced inside (aix.c prints with %s)."""
    b = bytearray((tag.encode('ascii') + b'\x00' * 64)[:64])
    b[min(nul, 63)] = 0
    return bytes(b)


def put_lvn(img, names, at=STD_LVN):
    for i, n in enumerate(names):
        img[at * S + i * 64:at * S + i * 64 + len(n)] = n


def put_pvd(img, pp_count, psn_part1, ppes, at=STD_PVD):
    struct.pack_into('>H', img, at * S + PP_COUNT, pp_count & 0xffff)
    struct.pack_into('>I', img, at * S + PSN_PART1, psn_part1 & 0xffffffff)
    for i, (lv_ix, lp_ix) in enumerate(ppes):
        off = at * S + PPE_BASE + i * 32
        if off + 8 > len(img):
            break
        # struct ppe: lv_ix at 0, lp_ix at 6 (res2/res4 in between).
        struct.pack_into('>H', img, off, lv_ix & 0xffff)
        struct.pack_into('>H', img, off + PPE_LP_IX, lp_ix & 0xffff)


def run(lv_ix, lp_start, lp_end):
    """A contiguous ppe run; on-disk lv_ix is the LV index plus one."""
    return [(lv_ix, lp) for lp in range(lp_start, lp_end + 1)]


def case(name, img, capacity=None, limit=None):
    """Write an image and its optional capacity/limit sidecar."""
    return (name, img, capacity, limit)


def emit(out, cases):
    os.makedirs(out, exist_ok=True)
    for name, img, capacity, limit in cases:
        with open(os.path.join(out, name), 'wb') as f:
            f.write(bytes(img))
        if capacity is not None or limit is not None:
            toks = []
            if capacity is not None:
                toks += ['capacity', str(capacity)]
            if limit is not None:
                toks += ['limit', str(limit)]
            with open(os.path.join(out, name + '.case'), 'w') as f:
                f.write(' '.join(toks) + '\n')


def named():
    c = []
    # Sector 7 read failure: the disk ends before sector 7.
    c.append(case('tiny.img', new_image(6)))
    # All-zero sector 7: version 0, the unsupported header.
    c.append(case('empty.img', new_image()))
    c.append(case('version0.img', image_with(version=0)))
    c.append(case('version2.img', image_with(version=2)))
    # Version 1 but no vgda (vgda_psn 0): header only.
    c.append(case('novgda.img', image_with(vgda_psn=0)))
    # vgda sector beyond the disk: read fails, numlvs stays 0.
    c.append(case('vgda_readfail.img', image_with(vgda_psn=TOTAL)))
    # vgda present, numlvs 0: no lvd walk.
    c.append(case('numlvs0.img', image_with(numlvs=0)))
    # lvd read fails (vgda in the last sector, lvd past the end).
    c.append(case('lvd_readfail.img', image_with(vgda_psn=TOTAL - 1,
                                                 numlvs=2)))
    # lvname guard: capacity ends before the 32-sector lvn read.
    c.append(case('lvn_guard.img', image_with(), capacity=200))
    # lvname mid-read failure: capacity covers the guard but the image ends
    # inside the name array.
    c.append(case('lvn_midfail.img', image_with(total=200),
                  capacity=1000))
    # pvd guard: lvn (8..39 with vgda_len 33) fits, pvd (25..88) does not.
    img = image_with(vgda_len=33, numlvs=1, total=41)
    put_lvd(img, [3])
    put_lvn(img, [mkname('vg0', 3)], at=STD_VGDA)
    c.append(case('pvd_guard.img', img))
    # pvd mid-read failure: capacity covers the guard, the image ends inside
    # the pvd read.
    c.append(case('pvd_midfail.img', image_with(vgda_len=33, numlvs=1,
                                                 total=60), capacity=1000))
    # Happy path: one contiguous LV of three pps.
    img = image_with(numlvs=1)
    put_lvd(img, [3])
    put_lvn(img, [mkname('rootvg', 6)])
    put_pvd(img, 3, 100, run(1, 1, 3))
    c.append(case('one_lv.img', img))
    # Two interleaved contiguous LVs.
    img = image_with(numlvs=2)
    put_lvd(img, [3, 2])
    put_lvn(img, [mkname('rootvg', 6), mkname('usrvg', 3)])
    put_pvd(img, 5, 40, [(1, 1), (2, 1), (1, 2), (2, 2), (1, 3)])
    c.append(case('two_lvs.img', img))
    # A gap in the ppe run: pps counted but the LV is not contiguous.
    img = image_with(numlvs=1)
    put_lvd(img, [3])
    put_lvn(img, [mkname('rootvg', 6)])
    put_pvd(img, 3, 10, [(1, 1), (1, 2), (1, 4)])
    c.append(case('noncontig.img', img))
    # On-disk lv_ix 0 wraps to UINT_MAX and trips the limit check.
    img = image_with(numlvs=1)
    put_lvd(img, [1])
    put_lvn(img, [mkname('zero', 4)])
    put_pvd(img, 2, 0, [(0, 1), (1, 1)])
    c.append(case('lvix_zero.img', img))
    # lv_ix past the limit.
    img = image_with(numlvs=1)
    put_lvd(img, [1])
    put_lvn(img, [mkname('big', 3)])
    put_pvd(img, 1, 0, [(300, 1)])
    c.append(case('lvix_big.img', img))
    # lp_ix 0 entries are skipped and reset the run.
    img = image_with(numlvs=1)
    put_lvd(img, [3])
    put_lvn(img, [mkname('rootvg', 6)])
    put_pvd(img, 5, 5, [(1, 0), (1, 1), (1, 2), (1, 0), (1, 3)])
    c.append(case('lpix_zero.img', img))
    # numlvs larger than one lvd sector: only the 16 valid entries count.
    img = image_with(numlvs=200)
    put_lvd(img, [1] * 16)
    put_lvn(img, [mkname('lv%02d' % i, 3) for i in range(16)])
    put_pvd(img, 2, 0, [(1, 1), (17, 1)])
    c.append(case('numlvs_big.img', img))
    # pp_count clamped to the ppe array size (1016).
    img = image_with(numlvs=1)
    put_lvd(img, [1])
    put_lvn(img, [mkname('rootvg', 6)])
    put_pvd(img, 2000, 7, [(1, 1)])
    c.append(case('numpps_clamp.img', img))
    # 1016 one-pp partitions: pp_buf overruns the 4096-byte seq_buf.
    img = image_with(numlvs=16)
    put_lvd(img, [1] * 16)
    put_lvn(img, [mkname('lv%02d' % i, 4) for i in range(16)])
    put_pvd(img, 1016, 0, [((i % 16) + 1, 1) for i in range(1016)])
    c.append(case('many_parts.img', img))
    # pp_size log2 with the high bits set: C's int shift is masked on x86,
    # so 33 behaves like 1 (pp_blocks_size 0).
    img = image_with(pp_size=33, numlvs=1)
    put_lvd(img, [1])
    put_lvn(img, [mkname('shift', 5)])
    put_pvd(img, 1, 1, [(1, 1)])
    c.append(case('shift_wrap.img', img))
    # psn_part1 with the sign bit set: negative in int, wraps in the u32 sum.
    img = image_with(numlvs=1)
    put_lvd(img, [1])
    put_lvn(img, [mkname('psn', 3)])
    put_pvd(img, 1, 0xffffffff, [(1, 1)])
    c.append(case('psn_wrap.img', img))
    # Same LV emitted twice (two separate runs): second put_partition
    # overwrites the first slot.
    img = image_with(numlvs=1)
    put_lvd(img, [2])
    put_lvn(img, [mkname('rootvg', 6)])
    put_pvd(img, 4, 3, [(1, 1), (1, 2), (1, 1), (1, 2)])
    c.append(case('double_run.img', img))
    return c


def image_with(version=1, pp_size=16, vgda_len=STD_VGDA_LEN,
               vgda_psn=STD_VGDA, numlvs=0, total=TOTAL):
    img = new_image(total)
    put_lvm_rec(img, version=version, pp_size=pp_size,
                vgda_len=vgda_len, vgda_psn=vgda_psn)
    put_vgda(img, numlvs)
    return img


def fuzz_img(rng):
    total = rng.choice([TOTAL, 64, 220, 48])
    img = new_image(total)
    version = rng.choice([0, 1, 2, rng.randint(0, 6)])
    pp_size = rng.choice([16, 12, 33, 0xffff, rng.randint(0, 40)])
    vgda_len = rng.choice([STD_VGDA_LEN, 33, 0, 0xfffffff0,
                           rng.randint(0, 400)])
    vgda_psn = rng.choice([STD_VGDA, 0, 1, total - 1, total, total + 3,
                           rng.randint(0, total + 10)])
    numlvs = rng.choice([0, 1, 2, 16, 17, 200, rng.randint(0, 300)])
    put_lvm_rec(img, version=version, pp_size=pp_size,
                vgda_len=vgda_len, vgda_psn=vgda_psn)
    put_vgda(img, numlvs)
    nvalid = min(16, numlvs)
    lvd = [rng.randint(0, 8) for _ in range(nvalid)]
    put_lvd(img, lvd)
    names = [mkname('l%02d' % i, rng.randint(0, 63)) for i in range(16)]
    # Place the name array where the parser will look for it (vgda_sector +
    # vgda_len - 33, u32 wrapping) when that position is inside the image.
    lvn_at = (STD_VGDA + vgda_len - 33) & 0xffffffff
    put_lvn(img, names, at=lvn_at if lvn_at < total else 0)
    pp_count = rng.choice([0, 1, 16, 255, 1016, 1017, 2000,
                           rng.randint(0, 1200)])
    psn_part1 = rng.choice([0, 100, 0xffffffff, rng.randint(0, 1 << 32) - 1])
    ppes = []
    for _ in range(rng.randint(0, min(pp_count, 1016))):
        lv_ix = rng.choice([1, 2, 3, 0, 256, 300, rng.randint(0, 20)])
        lp_ix = rng.choice([0, 1, 2, 3, 1, rng.randint(0, 8)])
        ppes.append((lv_ix, lp_ix))
    put_pvd(img, pp_count, psn_part1, ppes)
    # Force a NUL at the last byte of every 64-byte window so any region the
    # parser could read as lvnames stays NUL-terminated (aix.c prints names
    # with "%s" and over-reads otherwise). No field the parser reads sits at
    # offset 63 mod 64 within a sector, so this only touches name slots.
    for off in range(63, len(img), 64):
        img[off] = 0
    return img


def main():
    out = sys.argv[1]
    cases = named()
    emit(out, cases)
    rng = random.Random(20261122)
    fz = []
    for i in range(160):
        fz.append(case('fuzz%03d.img' % i, fuzz_img(rng)))
    emit(out, fz)
    print('generated %d images' % (len(cases) + len(fz)))


if __name__ == '__main__':
    sys.exit(main())

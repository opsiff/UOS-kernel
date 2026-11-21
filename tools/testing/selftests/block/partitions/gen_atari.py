#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate Atari AHDI/ICD partition images covering the interesting
atari.c paths.

Images whose default capacity (total sectors) would not exercise the
hd_size comparisons carry a <name>.case sidecar with the capacity and/or
limit the harness and the oracle must use for that image.
"""
import os, random, struct, sys

S = 512

def part_info(flg, ident, st, siz):
    b = bytearray(12)
    b[0] = flg & 0xff
    b[1:4] = ident
    struct.pack_into('>I', b, 4, st & 0xffffffff)
    struct.pack_into('>I', b, 8, siz & 0xffffffff)
    return bytes(b)

def rootsector(parts=None, icd=None):
    sec = bytearray(S)
    if parts:
        for i, p in enumerate(parts):
            if p is not None:
                sec[454 + i * 12:454 + (i + 1) * 12] = p
    if icd:
        for i, p in enumerate(icd):
            if p is not None:
                sec[342 + i * 12:342 + (i + 1) * 12] = p
    return bytes(sec)

def image(sectors, pad=4096):
    if not sectors:
        return b''
    total = max(sectors) + 1 + pad
    buf = bytearray(total * S)
    for idx, data in sectors.items():
        buf[idx * S:idx * S + len(data)] = data
    return bytes(buf)

def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    c = {}
    cases = {}

    def put(name, img, case=None):
        c[name] = img
        if case:
            cases[name] = case

    put('empty', b'')
    put('zeros', image({0: rootsector()}))
    put('one_primary',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    None, None, None])}))
    put('four_prim',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    part_info(1, b'BGM', 500, 300),
                                    part_info(0, b'LNX', 999, 100),
                                    part_info(1, b'RAW', 2000, 1000)])}))
    put('zero_part',
        image({0: rootsector(parts=[part_info(1, b'GEM', 0, 0),
                                    None, None, None])}))
    put('bad_id_char',
        image({0: rootsector(parts=[part_info(1, b'G!M', 100, 200),
                                    None, None, None])}))
    # 0x80-0xbf are 0 in the kernel ctype table: not alphanumeric.
    put('bad_id_high',
        image({0: rootsector(parts=[part_info(1, b'\x80\x81\x82', 100, 200),
                                    None, None, None])}))
    # Latin-1 letters count as alphanumeric in lib/ctype.c, so this id is
    # valid and must parse like an ASCII GEM entry.
    put('latin1_id',
        image({0: rootsector(parts=[part_info(1, b'\xff\xfe\xfd', 100, 200),
                                    None, None, None])}))
    put('flg_none',
        image({0: rootsector(parts=[part_info(0, b'GEM', 100, 200),
                                    None, None, None])}))
    put('hd_ok',
        image({0: rootsector(parts=[part_info(1, b'GEM', 4094, 2),
                                    None, None, None])}),
        'capacity 4096')
    put('hd_bad',
        image({0: rootsector(parts=[part_info(1, b'GEM', 4094, 3),
                                    None, None, None])}),
        'capacity 4096')
    put('st_eq_hd',
        image({0: rootsector(parts=[part_info(1, b'GEM', 4096, 0),
                                    None, None, None])}),
        'capacity 4096')
    put('st_gt_hd',
        image({0: rootsector(parts=[part_info(1, b'GEM', 4097, 0),
                                    None, None, None])}),
        'capacity 4096')
    # start + size wraps in u32 arithmetic before the hd_size compare.
    put('wrap_add',
        image({0: rootsector(parts=[part_info(1, b'GEM', 0x100, 0xfffffff0),
                                    None, None, None])}),
        'capacity 4096')
    # get_capacity() truncates to u32 in atari.c: capacity 2**32+100
    # truncates to 100, and start 60 + size 60 exceeds it. Without the
    # truncation the same entry is within capacity and valid.
    put('trunc_cap',
        image({0: rootsector(parts=[part_info(1, b'GEM', 60, 60),
                                    None, None, None])}),
        'capacity 4294967396')
    put('limit_small',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    part_info(1, b'BGM', 300, 100),
                                    None, None])}),
        'limit 1')

    # XGM extended partition chains.
    put('xgm_chain',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(1, b'XGM', 3, 0)]),
               5: rootsector(parts=[part_info(1, b'BGM', 1, 2),
                                    part_info(0, b'XGM', 0, 0)])}))
    put('xgm_deep',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 200),
                                    None, None, None]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(1, b'XGM', 4, 0)]),
               6: rootsector(parts=[part_info(1, b'BGM', 1, 5),
                                    part_info(1, b'XGM', 2, 0)]),
               8: rootsector(parts=[part_info(1, b'RAW', 1, 5),
                                    part_info(0, b'XGM', 0, 0)])}))
    put('xgm_bad_first',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None]),
               2: rootsector(parts=[part_info(0, b'GEM', 1, 5),
                                    part_info(1, b'XGM', 3, 0)])}))
    put('xgm_bad_id',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(1, b'ZZZ', 3, 0)])}))
    # The link points past the end of the image: atari.c printks the read
    # failure and returns -1 with the events already emitted.
    put('xgm_read_fail',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None])}, pad=0),
        'capacity 4096')
    # Self-referencing link: partsect repeats forever, the slot counter is
    # the only bound. Small limit exercises the "Maximum number" message.
    put('xgm_link_loop',
        image({0: rootsector(parts=[part_info(1, b'XGM', 1, 100),
                                    None, None, None]),
               1: rootsector(parts=[part_info(1, b'GEM', 0, 1),
                                    part_info(1, b'XGM', 0, 0)])}),
        'limit 8')
    # Link start + extensect wraps at 32 bits: 0xfffffffe + 2 wraps to 0,
    # so the walk reads sector 0 again. A 64-bit addition would land far past
    # the image and fail the read instead.
    put('xgm_link_wrap',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(1, b'XGM', 0xfffffffe, 0)])}))

    # ICD scheme: icdpart[0].id decides, per-entry flg decides emission.
    put('icd_basic',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    None, None, None],
                             icd=[part_info(1, b'GEM', 400, 50),
                                  part_info(0, b'BGM', 500, 60),
                                  part_info(1, b'RAW', 600, 70)])}))
    put('icd_full',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    None, None, None],
                             icd=[part_info(1, b'GEM', 400, 50),
                                  part_info(1, b'BGM', 500, 60),
                                  part_info(1, b'LNX', 600, 70),
                                  part_info(1, b'SWP', 700, 80),
                                  part_info(1, b'RAW', 800, 90),
                                  part_info(0, b'BGM', 900, 100),
                                  part_info(1, b'GEM', 1000, 110),
                                  part_info(1, b'ZZZ', 1100, 120)])}))
    # icdpart[0] is inactive: the id check alone opens the ICD block, the
    # entry loop then skips every flg-0 entry.
    put('icd_id0_inactive',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    None, None, None],
                             icd=[part_info(0, b'GEM', 400, 50),
                                  part_info(1, b'BGM', 500, 60)])}))
    put('icd_id0_bad',
        image({0: rootsector(parts=[part_info(1, b'GEM', 100, 200),
                                    None, None, None],
                             icd=[part_info(1, b'ZZZ', 400, 50),
                                  part_info(1, b'BGM', 500, 60)])}))
    # An XGM primary suppresses the ICD block even when icdpart is valid.
    put('xgm_wins_over_icd',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    None, None, None],
                             icd=[part_info(1, b'GEM', 400, 50)]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(0, b'XGM', 0, 0)])}))
    # Two XGM primaries: both walks run, sharing the slot counter.
    put('xgm_two_prim',
        image({0: rootsector(parts=[part_info(1, b'XGM', 2, 100),
                                    part_info(1, b'XGM', 3, 100),
                                    None, None]),
               2: rootsector(parts=[part_info(1, b'GEM', 1, 5),
                                    part_info(0, b'XGM', 0, 0)]),
               3: rootsector(parts=[part_info(1, b'BGM', 1, 5),
                                    part_info(0, b'XGM', 0, 0)])}))

    # Fuzz: random primary and icd fields, sector 0 always present, every
    # read lands on a zero sector so all runs are deterministic.
    rnd = random.Random(1234)
    ok_ids = [b'GEM', b'BGM', b'LNX', b'SWP', b'RAW']
    for i in range(80):
        parts = []
        for _ in range(4):
            if rnd.random() < 0.3:
                parts.append(None)
                continue
            idb = rnd.choice(ok_ids + [b'XGM', b'ZZZ',
                                       bytes(rnd.randrange(256)
                                             for _ in range(3))])
            parts.append(part_info(rnd.choice([0, 1]), idb,
                                   rnd.randrange(0, 4096),
                                   rnd.randrange(0, 4096)))
        icd = [part_info(rnd.choice([0, 1]),
                         rnd.choice(ok_ids + [b'XGM', b'ZZZ']),
                         rnd.randrange(0, 4096), rnd.randrange(0, 4096))
               for _ in range(8)]
        put('fuzz%03d' % i, image({0: rootsector(parts=parts, icd=icd)}))

    # Drop stale .img and .case files from an earlier generator version:
    # a leftover sidecar would silently change which capacity or limit a
    # case runs with.
    for old in os.listdir(out):
        if old.endswith('.img') or old.endswith('.case'):
            os.remove(os.path.join(out, old))
    for name, img in sorted(c.items()):
        with open(os.path.join(out, name + '.img'), 'wb') as f:
            f.write(img)
    for name, case in cases.items():
        with open(os.path.join(out, name + '.img.case'), 'w') as f:
            f.write(case + '\n')
    print('wrote', len(c), 'images to', out)

if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust IBM DASD label parser vs the C parser built as a
userspace oracle.

Compares the full normalised output (the return code, the literal pp_buf text
with its 4096-byte truncation semantics, and the partition set) on every
generated image. A <name>.img.case sidecar carries capacity/limit/geometry/
blocksize/geometry and the optional dasd info fields.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMGS = os.environ['IBM_IMGS']
SRC = os.path.abspath(os.path.join(HERE, '../../../../../block/partitions/ibm.c'))
HARNESS = os.path.join(HERE, 'ibm_harness')

TOKEN_ORDER = ('capacity', 'limit', 'blocksize', 'nr_sectors', 'heads',
               'sectors', 'cylinders')


def parse_out(out):
    lines = [l for l in out.splitlines() if not l.startswith('full ')]
    return lines


def main():
    fails = 0
    checked = 0
    # Refuses to run when the committed EBCDIC tables drift from the kernel
    # source (see extract-ebcdic.py).
    subprocess.check_call(['python3', os.path.join(HERE, 'extract-ebcdic.py')])
    subprocess.check_call(['rustc', '--edition', '2024', '-O',
                           os.path.join(HERE, 'ibm_harness.rs'),
                           '-o', HARNESS])
    tmp = tempfile.mkdtemp(prefix='ibm-oracle-')
    try:
        copy = os.path.join(tmp, 'ibm.c')
        shutil.copy(SRC, copy)
        # The oracle must be the in-tree parser byte for byte, otherwise a
        # stale copy would silently validate itself.
        subprocess.check_call(['cmp', '-s', SRC, copy])
        oracle = os.path.join(tmp, 'oracle')
        # -funsigned-char: KBUILD_CFLAGS sets it, and s390 GCC defaults
        # to unsigned char, so the oracle must not see signed char (the
        # ldl_version 0xf2 check in ibm.c depends on it).
        # -fno-strict-overflow: KBUILD_CFLAGS sets it too; the geo_size and
        # loff_t expressions of ibm.c wrap, and the oracle must not let the
        # compiler assume they cannot.
        subprocess.check_call(['gcc', '-O2', '-funsigned-char',
                               '-fno-strict-overflow', '-I',
                               os.path.join(HERE, 'ibm_oracle'),
                               os.path.join(HERE, 'ibm_oracle/oracle.c'),
                               copy, '-o', oracle])
        names = sorted(os.listdir(IMGS))
        for n in names:
            if not n.endswith('.img'):
                continue
            path = os.path.join(IMGS, n)
            extra = []
            case = os.path.join(IMGS, n + '.case')
            if os.path.exists(case):
                # Any sidecar fixes the whole argv layout, so every slot is
                # materialised from its default first; otherwise the values
                # would shift into the wrong slots.
                img_sectors = os.path.getsize(path) // 512
                vals = {
                    'capacity': str(img_sectors),
                    'limit': '256',
                    'blocksize': '512',
                    'nr_sectors': str(img_sectors),
                    'heads': '15',
                    'sectors': '63',
                    'cylinders': '0',
                }
                with open(case) as f:
                    toks = f.read().split()
                it = iter(toks)
                for t in it:
                    if t in vals:
                        vals[t] = next(it)
                    elif t == 'info':
                        vals['info'] = [next(it) for _ in range(8)]
                    else:
                        raise SystemExit('bad case token %s in %s' % (t, case))
                extra = [vals[k] for k in TOKEN_ORDER]
                if 'info' in vals:
                    extra += vals['info']
            rout = subprocess.check_output([HARNESS, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            cout = subprocess.check_output([oracle, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            checked += 1
            rlines = parse_out(rout)
            clines = parse_out(cout)
            if rlines != clines:
                fails += 1
                print('MISMATCH', n, extra)
                print('  rust:', rlines[:6])
                print('  c   :', clines[:6])
        print('checked %d images, %d mismatches' % (checked, fails))
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

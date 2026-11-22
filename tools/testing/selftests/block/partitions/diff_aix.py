#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust AIX parser vs the C parser built as a userspace
oracle.

Compares the full normalised output (the pr_warn messages, the return code,
the literal pp_buf text with its 4096-byte truncation semantics, and the
partition set) on every generated image. A <name>.img.case sidecar optionally
fixes capacity and limit for images whose default values would not exercise
the boundary paths.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMGS = os.environ['AIX_IMGS']
SRC = os.path.abspath(os.path.join(HERE, '../../../../../block/partitions/aix.c'))
HARNESS = os.path.join(HERE, 'aix_harness')


def parse_out(out):
    lines = [l for l in out.splitlines() if not l.startswith('full ')]
    return lines


def main():
    fails = 0
    checked = 0
    subprocess.check_call(['rustc', '--edition', '2024', '-O',
                           os.path.join(HERE, 'aix_harness.rs'),
                           '-o', HARNESS])
    tmp = tempfile.mkdtemp(prefix='aix-oracle-')
    try:
        copy = os.path.join(tmp, 'aix.c')
        shutil.copy(SRC, copy)
        # The oracle must be the in-tree parser byte for byte, otherwise a
        # stale copy would silently validate itself.
        subprocess.check_call(['cmp', '-s', SRC, copy])
        oracle = os.path.join(tmp, 'oracle')
        subprocess.check_call(['gcc', '-O2', '-I',
                               os.path.join(HERE, 'aix_oracle'),
                               os.path.join(HERE, 'aix_oracle/oracle.c'),
                               copy, '-o', oracle])
        names = sorted(os.listdir(IMGS))
        for n in names:
            if not n.endswith('.img'):
                continue
            path = os.path.join(IMGS, n)
            extra = []
            case = os.path.join(IMGS, n + '.case')
            if os.path.exists(case):
                with open(case) as f:
                    toks = f.read().split()
                it = iter(toks)
                for t in it:
                    if t == 'capacity':
                        extra.append(next(it))
                    elif t == 'limit':
                        if len(extra) < 1:
                            # The harness defaults capacity to the image
                            # size, so a limit-only sidecar must carry it
                            # explicitly to keep argv positions valid.
                            extra.append(str(os.path.getsize(path) // 512))
                        extra.append(next(it))
                    else:
                        raise SystemExit('bad case token %s in %s' % (t, case))
            rout = subprocess.check_output([HARNESS, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            cout = subprocess.check_output([oracle, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            checked += 1
            rlines = parse_out(rout)
            clines = parse_out(cout)
            if rlines != clines:
                fails += 1
                print('MISMATCH', n)
                print('  rust:', rlines[:6])
                print('  c   :', clines[:6])
        print('checked %d images, %d mismatches' % (checked, fails))
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

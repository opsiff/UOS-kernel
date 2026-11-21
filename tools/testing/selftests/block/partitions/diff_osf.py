#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust OSF parser vs the C parser built as a userspace
oracle."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMGS = os.environ['OSF_IMGS']
SRC = os.path.abspath(os.path.join(HERE, '../../../../../block/partitions/osf.c'))
HARNESS = os.path.join(HERE, 'osf_harness')


def run_rust(path):
    out = subprocess.check_output([HARNESS, path], text=True)
    ret = None
    parts = []
    for line in out.splitlines():
        f = line.split()
        if f[0] == 'ret':
            ret = int(f[1])
        elif f[0].startswith('p'):
            parts.append((int(f[0][1:]), int(f[1]), int(f[2])))
    return ret, parts


def main():
    fails = 0
    checked = 0
    subprocess.check_call(['rustc', '--edition', '2024', '-O',
                           os.path.join(HERE, 'osf_harness.rs'), '-o', HARNESS])
    tmp = tempfile.mkdtemp(prefix='osf-oracle-')
    try:
        copy = os.path.join(tmp, 'osf.c')
        shutil.copy(SRC, copy)
        # The oracle must be the in-tree parser byte for byte, otherwise a
        # stale copy would silently validate itself.
        subprocess.check_call(['cmp', '-s', SRC, copy])
        oracle = os.path.join(tmp, 'oracle')
        subprocess.check_call(['gcc', '-O2', '-I', os.path.join(HERE, 'osf_oracle'),
                               os.path.join(HERE, 'osf_oracle/oracle.c'),
                               copy, '-o', oracle])
        names = sorted(os.listdir(IMGS))
        for n in names:
            path = os.path.join(IMGS, n)
            rret, rparts = run_rust(path)
            out = subprocess.check_output([oracle, path], text=True)
            cret = None
            cparts = []
            for line in out.splitlines():
                f = line.split()
                if f[0] == 'ret':
                    cret = int(f[1])
                elif f[0].startswith('p'):
                    cparts.append((int(f[0][1:]), int(f[1]), int(f[2])))
            checked += 1
            if rret != cret or rparts != cparts:
                fails += 1
                print('MISMATCH', n, 'rust ret', rret, 'c ret', cret)
                print('  rust:', rparts[:8])
                print('  c   :', cparts[:8])
        print('checked %d images, %d mismatches' % (checked, fails))
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

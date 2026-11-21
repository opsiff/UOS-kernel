#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust Atari parser vs the C parser built as a userspace
oracle.

Compares the return code and the full event stream (partition entries,
pp_buf markers, diagnostic messages) on every generated image. A
<name>.img.case sidecar optionally fixes capacity and limit for images
whose default values would not exercise the boundary paths.
"""
import itertools
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMGS = os.environ['ATARI_IMGS']
SRC = os.path.abspath(os.path.join(HERE, '../../../../../block/partitions/atari.c'))
HARNESS = os.path.join(HERE, 'atari_harness')


def parse_out(out):
    ret = None
    events = []
    for line in out.splitlines():
        if line.startswith('ret '):
            ret = int(line.split()[1])
        elif line.startswith('full '):
            # The harness reports the writer overflow flag; the oracle has no
            # equivalent because it never renders through the event buffer.
            continue
        else:
            events.append(line)
    return ret, events


def run(path, argv):
    out = subprocess.check_output(argv, text=True)
    return parse_out(out)


def main():
    fails = 0
    checked = 0
    subprocess.check_call(['rustc', '--edition', '2024', '-O',
                           os.path.join(HERE, 'atari_harness.rs'),
                           '-o', HARNESS])
    tmp = tempfile.mkdtemp(prefix='atari-oracle-')
    try:
        copy = os.path.join(tmp, 'atari.c')
        shutil.copy(SRC, copy)
        # The oracle must be the in-tree parser byte for byte, otherwise a
        # stale copy would silently validate itself.
        subprocess.check_call(['cmp', '-s', SRC, copy])
        oracle = os.path.join(tmp, 'oracle')
        subprocess.check_call(['gcc', '-O2', '-I',
                               os.path.join(HERE, 'atari_oracle'),
                               os.path.join(HERE, 'atari_oracle/oracle.c'),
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
                            extra.append('')
                        extra.append(next(it))
                    else:
                        raise SystemExit('bad case token %s in %s' % (t, case))
            rret, revents = run(path, [HARNESS, path] + extra)
            cret, cevents = run(path, [oracle, path] + extra)
            checked += 1
            if rret != cret or revents != cevents:
                fails += 1
                print('MISMATCH', n, 'rust ret', rret, 'c ret', cret)
                for r, cc in itertools.zip_longest(revents, cevents,
                                                   fillvalue='<none>'):
                    if r != cc:
                        print('  rust:', r)
                        print('  c   :', cc)
                        break
        print('checked %d images, %d mismatches' % (checked, fails))
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

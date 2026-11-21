#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust sun parser vs the verbatim sun.c compiled model.

This is the no-root phase of the sun differential suite. It compares the
return code, the partition set (number/from/size/flags) and the pp_buf text
against the real C parser compiled with a minimal shim (sun_cmodel), so it
covers the ADDPART_FLAG_* bits and the pp_buf markers that the kernel-side
loop comparison (sun_diff.py) cannot observe through sysfs."""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(HERE, 'sun_harness')
CMODEL = os.path.join(HERE, 'sun_cmodel', 'cmodel')
IMGS = os.environ['SUN_PARTS_IMGS']
NAME = 'loop0'


def rust_parse(path):
    out = subprocess.check_output([HARNESS, path], text=True)
    ret = None
    parts = []
    for line in out.splitlines():
        f = line.split()
        if f[0] == 'ret':
            ret = int(f[1])
        elif f[0].startswith('p') and len(f[0]) > 1 and f[0][1:].isdigit():
            parts.append((int(f[0][1:]), int(f[1]), int(f[2]), int(f[3])))
    return ret, parts


def rust_ppbuf(parts):
    buf = ''
    for n, _f, _s, _fl in parts:
        buf += ' %s%d' % (NAME, n)
    buf += '\n'
    return buf


def cmodel_parse(path):
    out = subprocess.check_output([CMODEL, path], text=True,
                                  stderr=subprocess.STDOUT)
    ret = None
    parts = []
    ppbuf = None
    msg = False
    for line in out.splitlines():
        if line.startswith('ret '):
            ret = int(line.split()[1])
        elif line.startswith('ppbuf '):
            ppbuf = line[6:]
        elif line.startswith('p') and len(line) > 1 and line[1].isdigit():
            f = line.split()
            parts.append((int(f[0][1:]), int(f[1]), int(f[2]), int(f[3])))
        elif 'PRINTK' in line:
            msg = True
    return ret, parts, ppbuf, msg


def main():
    fails = 0
    names = sorted(os.listdir(IMGS))
    for n in names:
        path = os.path.join(IMGS, n)
        rret, rparts = rust_parse(path)
        cret, cparts, cppbuf, cmsg = cmodel_parse(path)
        # Rust ret 2 (bad checksum) maps to C ret 0 plus the printk.
        if rret == 2:
            ok = (cret == 0 and cmsg and not rparts and not cparts)
        else:
            # The model prints "ppbuf <text>\n"; splitlines consumes that
            # trailing newline, so append it back: sun.c always ends the
            # buffer with a single "\n" on the success path.
            ok = (rret == cret and rparts == cparts
                  and (cppbuf + '\n') == rust_ppbuf(rparts))
        if not ok:
            fails += 1
            print('MISMATCH', n)
            print('  rust ret', rret, rparts)
            print('  c    ret', cret, cparts, 'msg', cmsg)
            print('  c ppbuf', repr(cppbuf))
            print('  r ppbuf', repr(rust_ppbuf(rparts)))
    print('checked %d images, %d mismatches' % (len(names), fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust mac parser vs the verbatim mac.c compiled model.

This is the no-root phase of the mac differential suite. It compares the
return code, the partition set (number/from/size/flags) and the pp_buf text
against the real C parser compiled with a minimal shim (mac_cmodel), so it
covers the ADDPART_FLAG_* bits and the pp_buf markers that the kernel-side
loop comparison (mac_diff.py) cannot observe through sysfs."""
import os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(HERE, 'mac_harness')
CMODEL = os.path.join(HERE, 'mac_cmodel', 'cmodel')
IMGS = os.environ['MAC_PARTS_IMGS']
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


def visible(parts):
    # mac.c emits entries even for zero-length partitions, so a slot is
    # untouched only when all three fields are zero; filter both sides the
    # same way. Emission itself is covered by the pp_buf text, where every
    # put_partition() adds one " <name><n>".
    return [p for p in parts if p[1] != 0 or p[2] != 0 or p[3] != 0]


def rust_ppbuf(parts, newline=True):
    buf = ' [mac]'
    for n, _f, _s, _fl in parts:
        buf += ' %s%d' % (NAME, n)
    if newline:
        buf += '\n'
    return buf


def cmodel_parse(path):
    out = subprocess.check_output([CMODEL, path], text=True,
                                  stderr=subprocess.STDOUT)
    ret = None
    parts = []
    ppbuf = None
    for line in out.splitlines():
        if line.startswith('ret '):
            ret = int(line.split()[1])
        elif line.startswith('ppbuf '):
            ppbuf = line[6:]
        elif line.startswith('p') and len(line) > 1 and line[1].isdigit():
            f = line.split()
            parts.append((int(f[0][1:]), int(f[1]), int(f[2]), int(f[3])))
    return ret, parts, ppbuf


def main():
    fails = 0
    names = sorted(os.listdir(IMGS))
    for n in names:
        path = os.path.join(IMGS, n)
        rret, rparts = rust_parse(path)
        cret, cparts, cppbuf = cmodel_parse(path)
        # The model prints "ppbuf <text>\n"; splitlines consumes that
        # trailing newline, so append it back: mac.c always ends the buffer
        # with a single "\n" on the success path. On every early return the
        # C side never touches the buffer, while the Rust side reconstructs
        # the " [mac]" prefix unconditionally, so the text is only compared
        # when the parse succeeded.
        if rret == 1:
            ok = (rret == cret and visible(rparts) == visible(cparts)
                  and (cppbuf + '\n') == rust_ppbuf(rparts))
        elif rret == -4:
            # Mid-loop read failure: mac.c already wrote the marker and the
            # entries parsed so far, but returns before the trailing newline.
            # The Rust shim maps -4 back to -1, so the model return is -1.
            ok = (cret == -1 and visible(rparts) == visible(cparts)
                  and cppbuf == rust_ppbuf(rparts, newline=False))
        else:
            ok = (rret == cret and visible(rparts) == visible(cparts)
                  and cppbuf == '')
        if not ok:
            fails += 1
            print('MISMATCH', n)
            print('  rust ret', rret, rparts)
            print('  c    ret', cret, cparts)
            print('  c ppbuf', repr(cppbuf))
            print('  r ppbuf', repr(rust_ppbuf(rparts)))
    print('checked %d images, %d mismatches' % (len(names), fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

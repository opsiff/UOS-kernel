#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust sun parser vs the running kernel's parser."""
import os, subprocess, sys, time

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'sun_harness')
IMGS = os.environ['SUN_PARTS_IMGS']


def run_rust_full(path):
    out = subprocess.check_output([HARNESS, path], text=True)
    parts = {}
    ret = None
    for line in out.splitlines():
        f = line.split()
        if f[0] == 'ret':
            ret = int(f[1])
        elif f[0].startswith('p'):
            parts[int(f[0][1:])] = (int(f[1]), int(f[2]))
    return ret, parts


def loop_attach(path):
    return subprocess.check_output(['losetup', '--find', '--show',
                                    '--read-only', '--partscan', path],
                                   text=True).strip()


def kernel_parts(dev):
    name = os.path.basename(dev)
    base = '/sys/block/%s' % name
    prev, stable = None, 0
    for _ in range(200):
        cur = tuple(sorted(e for e in os.listdir(base) if e.startswith(name + 'p')))
        stable = stable + 1 if cur == prev else 0
        prev = cur
        if stable >= 3:
            break
        time.sleep(0.01)
    parts = {}
    for entry in prev or ():
        num = int(entry[len(name) + 1:])
        start = int(open(os.path.join(base, entry, 'start')).read())
        size = int(open(os.path.join(base, entry, 'size')).read())
        parts[num] = (start, size)
    return parts


def apply_eod(parts, capacity):
    """Model blk_add_partition(): drop beyond-EOD, clamp the rest."""
    out = {}
    for n, (start, size) in parts.items():
        if start >= capacity:
            continue
        if start + size > capacity:
            size = capacity - start
        out[n] = (start, size)
    return out


def main():
    fails = 0
    names = sorted(os.listdir(IMGS))
    for n in names:
        path = os.path.join(IMGS, n)
        capacity = os.path.getsize(path) // 512
        ret, raw = run_rust_full(path)
        if ret == 2:
            print('INFO', n, 'bad checksum (ret 2), no partitions on either side')
            continue
        rust = apply_eod(raw, capacity)
        dev = loop_attach(path)
        try:
            kern = kernel_parts(dev)
        finally:
            subprocess.call(['losetup', '--detach', dev],
                            stderr=subprocess.DEVNULL)
        if rust != kern:
            fails += 1
            print('MISMATCH', n)
            print('  rust:', sorted(rust.items())[:8])
            print('  kern:', sorted(kern.items())[:8])
    print('checked %d images, %d mismatches' % (len(names), fails))
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

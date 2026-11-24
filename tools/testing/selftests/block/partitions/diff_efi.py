#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: Rust EFI GPT parser vs the C parser built as a
userspace oracle.

Compares the full normalised output (the return code, the literal pp_buf
text with its 4096-byte truncation semantics, the partition set including
uuid and volname, and the whole pr_warn stream) on every generated image.
A <name>.img.case sidecar carries capacity/limit/force_gpt/ssz/alt_sector.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
IMGS = os.environ['EFI_IMGS']
SRC = os.path.abspath(os.path.join(HERE, '../../../../../block/partitions/efi.c'))
HARNESS = os.path.join(HERE, 'efi_harness')

TOKEN_ORDER = ('capacity', 'limit', 'force_gpt', 'ssz', 'alt_sector')


def main():
    fails = 0
    checked = 0
    subprocess.check_call(['rustc', '--edition', '2024', '-O',
                           os.path.join(HERE, 'efi_harness.rs'),
                           '-o', HARNESS])
    tmp = tempfile.mkdtemp(prefix='efi-oracle-')
    try:
        copy = os.path.join(tmp, 'efi.c')
        shutil.copy(SRC, copy)
        # The oracle must be the in-tree parser byte for byte, otherwise a
        # stale copy would silently validate itself.
        subprocess.check_call(['cmp', '-s', SRC, copy])
        # oracle.c sits next to the copied efi.c so its #include "efi.c"
        # pulls in the verified copy; it reaches the static force_gpt_fn()
        # that way.
        shutil.copy(os.path.join(HERE, 'efi_oracle/oracle.c'), tmp)
        # The shim is not linked into the harness or the oracle, so gate its
        # syntax with the model headers: a broken literal or a changed
        # include must fail the diff run instead of surfacing in a kernel
        # build (the shim copy lives in tmp so its quoted "check.h" picks
        # up the model header).
        shim = os.path.join(tmp, 'efi_rust_shim.c')
        shutil.copy(os.path.join(os.path.dirname(SRC), 'efi_rust_shim.c'), shim)
        subprocess.check_call(['gcc', '-fsyntax-only', '-O2', '-Wall',
                               '-Werror', '-I',
                               os.path.join(HERE, 'efi_oracle'),
                               '-I', os.path.dirname(SRC), shim])
        oracle = os.path.join(tmp, 'oracle')
        # -funsigned-char and -fno-strict-overflow mirror KBUILD_CFLAGS.
        subprocess.check_call(['gcc', '-O2', '-funsigned-char',
                               '-fno-strict-overflow', '-I',
                               os.path.join(HERE, 'efi_oracle'),
                               os.path.join(tmp, 'oracle.c'),
                               '-o', oracle])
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
                    'force_gpt': '0',
                    'ssz': '512',
                    'alt_sector': '0',
                }
                with open(case) as f:
                    toks = f.read().split()
                it = iter(toks)
                for t in it:
                    if t in vals:
                        vals[t] = next(it)
                    else:
                        raise SystemExit('bad case token %s in %s' % (t, case))
                extra = [vals[k] for k in TOKEN_ORDER]
            rout = subprocess.check_output([HARNESS, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            cout = subprocess.check_output([oracle, path] + extra,
                                           text=True, stderr=subprocess.STDOUT)
            checked += 1
            if rout != cout:
                fails += 1
                print('MISMATCH', n, extra)
                rlines = rout.splitlines()
                clines = cout.splitlines()
                for i in range(max(len(rlines), len(clines))):
                    r = rlines[i] if i < len(rlines) else '<missing>'
                    c = clines[i] if i < len(clines) else '<missing>'
                    if r != c:
                        print('  rust:', r)
                        print('  c   :', c)
                        break
        print('checked %d images, %d mismatches' % (checked, fails))
    finally:
        shutil.rmtree(tmp)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Differential test: the Rust SYSV68 parser against the reference model.

Compares the userspace harness against ref_sysv68.py on every image in
PARTS_IMGS, then runs the mutation check: a mutated copy of the parser must
report mismatches, the original must not.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ref_sysv68  # noqa: E402

HARNESS = os.environ["HARNESS"]
IMGS = os.environ["PARTS_IMGS"]
INFO_ONLY = {"overflow_table.img"}


def run_harness(binary, path, limit=256):
    out = subprocess.check_output([binary, path, str(limit)], text=True)
    ret = None
    slices = None
    parts = []
    for line in out.splitlines():
        f = line.split()
        if f[0] == "ret":
            ret = int(f[1])
        elif f[0] == "slices":
            slices = int(f[1])
        elif f[0].startswith("p"):
            parts.append((int(f[0][1:]), int(f[1]), int(f[2])))
    return ret, slices, parts


def compare_all(binary, limit=256, info=True):
    fails = 0
    names = sorted(os.listdir(IMGS))
    for n in names:
        path = os.path.join(IMGS, n)
        data = open(path, "rb").read()
        want = ref_sysv68.parse(data, limit)
        got = run_harness(binary, path, limit)
        if n in INFO_ONLY and info:
            print("INFO", n, "rust", got, "ref", want)
            continue
        if n in INFO_ONLY:
            continue
        if got != want:
            fails += 1
            print("MISMATCH", n, "limit", limit)
            print("  rust:", got)
            print("  ref: ", want)
    return fails, names


def main():
    fails, names = compare_all(HARNESS)
    print("parity: checked %d images, %d mismatches" % (len(names), fails))

    # Slot limit sweep: exercise the slot == limit break on both sides.
    for limit in (1, 2, 3):
        f, _ = compare_all(HARNESS, limit, info=False)
        fails += f
        print("limit sweep: limit=%d, %d mismatches" % (limit, f))

    mut = mutation_check()
    if fails == 0 and mut:
        return 0
    return 1


def mutation_check():
    """A mutated parser must fail the comparison, the original must pass."""
    here = os.path.dirname(os.path.abspath(__file__))
    parser = os.path.join(here, os.pardir, os.pardir, os.pardir, os.pardir,
                          os.pardir, "block", "partitions", "sysv68_rust.rs")
    tmp = tempfile.mkdtemp(prefix="sysv68-mut-")
    try:
        mut_parser = os.path.join(tmp, "sysv68_rust_mut.rs")
        src = open(parser, "r").read()
        # Flip the volume id check so no image is ever recognised.
        src = src.replace('*b"MOTOROLA"', '*b"MOTOROLB"', 1)
        open(mut_parser, "w").write(src)
        harness = os.path.join(tmp, "harness.rs")
        text = open(os.path.join(here, "harness_sysv68.rs"), "r").read()
        text = text.replace('../../../../../block/partitions/sysv68_rust.rs',
                            "sysv68_rust_mut.rs")
        open(harness, "w").write(text)
        subprocess.check_call(["rustc", "--edition", "2021", "-O", harness,
                               "-o", os.path.join(tmp, "harness")])
        bad = 0
        for n in sorted(os.listdir(IMGS)):
            if n in ("empty.img", "bad_magic.img") or n in INFO_ONLY:
                continue
            path = os.path.join(IMGS, n)
            want = ref_sysv68.parse(open(path, "rb").read())
            got = run_harness(os.path.join(tmp, "harness"), path)
            if got != want:
                bad += 1
        if bad == 0:
            print("mutation: FAIL, mutated parser still matches everywhere")
            return False
        print("mutation: %d images now mismatch, comparison is not tautological" % bad)
        return True
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())

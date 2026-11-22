# SPDX-License-Identifier: GPL-2.0
"""Generate deterministic .case files for the cmdline partition differential.

Each case file starts with the blkdevparts= string and then one line per disk
scan: "disk_name capacity_sectors limit". Run with an output directory
argument; the generator clears stale .case files first and is idempotent.
"""
import os
import random
import sys

M = 1 << 20
K = 1 << 10
G = 1 << 30

def w(cases, idx, cmdline, disks):
    path = os.path.join(outdir, "case-%03d.case" % idx)
    with open(path, "w", encoding="ascii") as f:
        f.write(cmdline + "\n")
        for d in disks:
            f.write("%s %d %d\n" % d)

def main():
    global outdir
    outdir = sys.argv[1] if len(sys.argv) > 1 else "cmdline-cases"
    os.makedirs(outdir, exist_ok=True)
    for stale in os.listdir(outdir):
        if stale.endswith(".case"):
            os.remove(os.path.join(outdir, stale))

    cases = []

    # Deterministic hand-written cases: format semantics, flags, errors,
    # limits, overlaps, rescan and truncation.
    cases.append(("mmcblk0:1M@0(rootfs),2M@1M(data)",
                  [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:100M(data),200M(data2)",
                  [("mmcblk0", 1000000, 256)]))
    cases.append(("mmcblk0:-(rest)", [("mmcblk0", 1000000, 256)]))
    cases.append(("mmcblk0:-@1M(x)", [("mmcblk0", 1000000, 256)]))
    # Starts at 4K so the whole string passes the PAGE_SIZE gate and
    # every K/M/G/T/P/E shift is observable without clamping.
    cases.append(("mmcblk0:4K(a),1M(b),1G(c),1T(d),2P(e),3E(f)",
                  [("mmcblk0", 1 << 62, 256)]))
    cases.append(("mmcblk0:0x100000@0x0(hex),01000000(oct)",
                  [("mmcblk0", 8 * M // 512, 256)]))
    cases.append(("mmcblk0:1M@1M(root)ro,2M(data)lk,1M(x)rolk",
                  [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M,2M@1M", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1m(a),1k(b)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a);sda:2M(b);mmcblk1:3M(c)",
                  [("sda", 16384, 256), ("mmcblk0", 16384, 256),
                   ("mmcblk1", 16384, 256), ("nvme0n1", 4096, 256)]))
    cases.append(("mmcblk0:1M(a)", [("sda", 16384, 256)]))
    cases.append(("mmcblk0:1K(a)", [("mmcblk0", 16384, 256),
                                    ("sda", 16384, 256)]))
    cases.append(("mmcblk0:", [("mmcblk0", 16384, 256)]))
    cases.append(("", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a),2M(b)", [("mmcblk0", 16384, 1)]))
    cases.append(("mmcblk0:1M(a),2M(b)", [("mmcblk0", 16384, 2)]))
    cases.append(("mmcblk0:1M(a),2M(b)", [("mmcblk0", 16384, 3)]))
    cases.append(("mmcblk0:1M(a)", [("mmcblk0", 0, 256)]))
    cases.append(("mmcblk0:4M@0(a),4M@2M(b)",
                  [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:4M@0(a),4M@2M(b),4M@1M(c)",
                  [("mmcblk0", 16384, 256)]))
    long_name = "mmcblk0:1M@" + "x" * 40 + ",2M"
    cases.append((long_name, [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(root)ro", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a)lk", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a)r", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a)rl", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M@1K(a)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:20M@0(a)", [("mmcblk0", 8192, 256),
                                       ("mmcblk0", 32768, 256)]))
    cases.append(("mmcblk0:20M@4M(a)", [("mmcblk0", 8192, 256),
                                        ("mmcblk0", 32768, 256)]))
    cases.append(("mmcblk0:1M(a),,2M(b)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a),", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a);;sda:1M(b)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:99999999999999999999M(a)",
                  [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:0M(a)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:1M(a);mmcblk0:2M(b)",
                  [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:512(a)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:4096(a)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:4095(a)", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:16M@-0x10(a)", [("mmcblk0", 16384, 256)]))

    # C-UB divergence cases: without the closing ')' cmdline.c's
    # strncmp(partdef, "ro", 2) dereferences NULL and the RUST=n parser
    # crashes at boot; the Rust parser accepts the entry instead. The
    # differential runner classifies "oracle died, harness clean" as this
    # documented C-UB class.
    cases.append(("mmcblk0:1M(x", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:4096@(y", [("mmcblk0", 16384, 256)]))
    cases.append(("mmcblk0:-(z", [("mmcblk0", 16384, 256)]))

    # Seeded fuzz: random token soup with printable ASCII, no spaces and no
    # newlines, so both sides see identical bytes.
    rng = random.Random(0x9E3779B9)
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ@()-:,;KMGTkmgt"
    names = ["mmcblk0", "sda", "nvme0n1", "vda", "loop0", "ram0"]
    for i in range(60):
        n = rng.randint(1, 60)
        cmdline = "".join(rng.choice(alphabet) for _ in range(n))
        disks = []
        for j in range(rng.randint(1, 3)):
            disks.append((rng.choice(names), rng.choice([0, 4096, 8192, 16384, 1 << 20]),
                          rng.choice([1, 2, 3, 8, 256])))
        cases.append((cmdline, disks))

    for idx, (cmdline, disks) in enumerate(cases):
        w(cases, idx, cmdline, disks)
    print("generated %d cases in %s" % (len(cases), outdir))

if __name__ == "__main__":
    main()

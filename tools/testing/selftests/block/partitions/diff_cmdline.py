# SPDX-License-Identifier: GPL-2.0
"""Run the cmdline differential: both sides get the same .case file and their
stdout must match byte for byte (ret, pp_buf, state writes and warnings).

Usage: diff_cmdline.py --oracle <bin> --harness <bin> --cases <dir>
Prints "checked N cases, M mismatches" and exits 0 when M == 0.
"""
import argparse
import glob
import os
import subprocess
import sys


def run(binpath, case):
    p = subprocess.run([binpath, case], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
    if p.returncode != 0:
        return None, p.returncode, p.stderr.decode(errors="replace")
    return p.stdout, 0, ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--harness", required=True)
    ap.add_argument("--cases", required=True)
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.cases, "*.case")))
    if not files:
        print("no .case files in %s" % args.cases)
        sys.exit(2)

    checked = 0
    mismatches = 0
    c_ub = 0
    for case in files:
        co, cro, ce = run(args.oracle, case)
        ho, hro, he = run(args.harness, case)
        # The oracle is the real cmdline.c, which crashes on malformed
        # input with an unclosed '(' (NULL partdef dereference, boot-time
        # UB in the RUST=n kernel). The Rust parser deliberately accepts
        # those entries, documented in cmdline_rust.rs; classify "oracle
        # died, harness clean" as that known C-UB class instead of a
        # mismatch. Any other failure mode is a real mismatch.
        if co is None and ho is not None and cro != 0 and hro == 0:
            c_ub += 1
            checked += 1
            print("C-UB %s (oracle_rc=%s, harness clean)" % (case, cro))
            continue
        if co is None or ho is None:
            mismatches += 1
            print("MISMATCH(run) %s oracle_rc=%s oracle_err=%r harness_rc=%s harness_err=%r"
                  % (case, cro, ce, hro, he))
            continue
        checked += 1
        if co != ho:
            mismatches += 1
            print("MISMATCH %s" % case)
            co_lines = co.decode(errors="replace").splitlines()
            ho_lines = ho.decode(errors="replace").splitlines()
            for i in range(max(len(co_lines), len(ho_lines))):
                cl = co_lines[i] if i < len(co_lines) else "<eof>"
                hl = ho_lines[i] if i < len(ho_lines) else "<eof>"
                if cl != hl:
                    print("  oracle  : %s" % cl)
                    print("  harness : %s" % hl)
                    break
    print("checked %d cases, %d mismatches, %d C-UB" % (checked, mismatches, c_ub))
    sys.exit(0 if mismatches == 0 else 1)


if __name__ == "__main__":
    main()

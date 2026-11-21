#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: PARTS_IMGS=<dir with *.img> ./run_sysv68.sh
#
# Differential test: the Rust SYSV68 parser against a reference model of
# block/partitions/sysv68.c, plus a mutation check. Unlike run.sh this
# needs no root and no loop devices; without PARTS_IMGS it generates its
# own deterministic image set.

set -eu

here=$(dirname "$0")
imgs="${PARTS_IMGS:-}"
if [ -z "$imgs" ]; then
	imgs="$here/sysv68-img"
	python3 "$here/gen_sysv68.py" "$imgs"
fi

rustc --edition 2021 -O "$here/harness_sysv68.rs" -o "$here/harness_sysv68"

HARNESS="$here/harness_sysv68" PARTS_IMGS="$imgs" python3 "$here/diff_sysv68.py"

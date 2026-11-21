#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: SUN_PARTS_IMGS=<dir with *.img> ./sun_run.sh
#
# Two comparisons of the in-tree Rust sun parser:
# 1. no-root phase: the verbatim sun.c compiled with a minimal shim
#    (sun_cmodel) compared field by field, including the ADDPART_FLAG_*
#    bits and the pp_buf text;
# 2. root phase: the running kernel's parser via loop devices (skips when
#    not root, see sun_diff.py).

set -eu

if [ -z "${SUN_PARTS_IMGS:-}" ]; then
	echo "SKIP: set SUN_PARTS_IMGS to a directory of partition images (see sun_gen.py)"
	exit 4
fi

here=$(dirname "$0")

if ! command -v rustc >/dev/null 2>&1; then
	echo "SKIP: rustc not found"
	exit 4
fi
rustc --edition 2021 -O "$here/sun_harness.rs" -o "$here/sun_harness"

if command -v gcc >/dev/null 2>&1; then
	# Copy sun.c next to the model so its #include "check.h" resolves to the
	# minimal model header instead of the real kernel one. The copy is a
	# transient build artifact and is removed right after the compile.
	cp "$here/../../../../../block/partitions/sun.c" "$here/sun_cmodel/.sun.c"
	trap 'rm -f "$here/sun_cmodel/.sun.c"' EXIT
	gcc -O2 -Wall -Werror -I "$here/sun_cmodel" \
		"$here/sun_cmodel/model.c" "$here/sun_cmodel/.sun.c" \
		-o "$here/sun_cmodel/cmodel"
	rm -f "$here/sun_cmodel/.sun.c"
	trap - EXIT
	SUN_PARTS_IMGS="$SUN_PARTS_IMGS" python3 "$here/sun_cmodel_diff.py"
else
	echo "SKIP: gcc not found, cmodel phase skipped"
fi

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root for loop devices, kernel phase skipped"
	exit 4
fi
SUN_PARTS_IMGS="$SUN_PARTS_IMGS" python3 "$here/sun_diff.py"

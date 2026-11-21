#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: MAC_PARTS_IMGS=<dir with *.img> ./mac_run.sh
#
# Two comparisons of the in-tree Rust mac parser:
# 1. no-root phase: the verbatim mac.c compiled with a minimal shim
#    (mac_cmodel) compared field by field, including the ADDPART_FLAG_*
#    bits and the pp_buf text;
# 2. root phase: the running kernel's parser via loop devices (skips when
#    not root, see mac_diff.py).

set -eu

if [ -z "${MAC_PARTS_IMGS:-}" ]; then
	echo "SKIP: set MAC_PARTS_IMGS to a directory of partition images (see mac_gen.py)"
	exit 4
fi

here=$(dirname "$0")

if ! command -v rustc >/dev/null 2>&1; then
	echo "SKIP: rustc not found"
	exit 4
fi
rustc --edition 2021 -O "$here/mac_harness.rs" -o "$here/mac_harness"

if command -v gcc >/dev/null 2>&1; then
	# Copy mac.c and mac.h next to the model so the #include "check.h" and
	# #include "mac.h" resolve to the minimal model files instead of the
	# real kernel ones. The copies are transient build artifacts and are
	# removed right after the compile.
	cp "$here/../../../../../block/partitions/mac.c" "$here/mac_cmodel/.mac.c"
	cp "$here/../../../../../block/partitions/mac.h" "$here/mac_cmodel/mac.h"
	trap 'rm -f "$here/mac_cmodel/.mac.c" "$here/mac_cmodel/mac.h"' EXIT
	gcc -O2 -Wall -Werror -I "$here/mac_cmodel" \
		"$here/mac_cmodel/model.c" "$here/mac_cmodel/.mac.c" \
		-o "$here/mac_cmodel/cmodel"
	rm -f "$here/mac_cmodel/.mac.c" "$here/mac_cmodel/mac.h"
	trap - EXIT
	MAC_PARTS_IMGS="$MAC_PARTS_IMGS" python3 "$here/mac_cmodel_diff.py"
else
	echo "SKIP: gcc not found, cmodel phase skipped"
fi

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root for loop devices, kernel phase skipped"
	exit 4
fi
MAC_PARTS_IMGS="$MAC_PARTS_IMGS" python3 "$here/mac_diff.py"

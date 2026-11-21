#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: PARTS_SGI_IMGS=<dir with *.img> ./run_sgi.sh
#
# Builds the userspace harness from the in-tree parser source and compares it
# against the running kernel's SGI parser via loop devices.

set -eu

if [ -z "${PARTS_SGI_IMGS:-}" ]; then
	echo "SKIP: set PARTS_SGI_IMGS to a directory of SGI label images (see gen_sgi.py)"
	exit 4
fi

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root for loop devices"
	exit 4
fi

here=$(dirname "$0")
rustc --edition 2021 -O "$here/harness_sgi.rs" -o "$here/harness_sgi"
PARTS_SGI_IMGS="$PARTS_SGI_IMGS" python3 "$here/diff_sgi.py"

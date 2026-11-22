#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: AIX_IMGS=<dir with *.img> ./aix-run.sh
#
# Builds the userspace Rust harness and the C oracle from the in-tree parser
# sources and compares them on the generated images. Unlike run.sh this test
# needs no root: the oracle is the real block/partitions/aix.c compiled in
# userspace, not the running kernel.

set -eu

if [ -z "${AIX_IMGS:-}" ]; then
	echo "SKIP: set AIX_IMGS to a directory of partition images (see gen_aix.py)"
	exit 4
fi

AIX_IMGS="${AIX_IMGS:-}" python3 "$(dirname "$0")/diff_aix.py"

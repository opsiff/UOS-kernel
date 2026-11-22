#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: IBM_IMGS=<dir with *.img> ./ibm-run.sh
#
# Builds the userspace Rust harness and the C oracle from the in-tree parser
# sources and compares them on the generated images. Unlike run.sh this test
# needs no root: the oracle is the real block/partitions/ibm.c compiled in
# userspace, not the running kernel.

set -eu

if [ -z "${IBM_IMGS:-}" ]; then
	echo "SKIP: set IBM_IMGS to a directory of partition images (see gen_ibm.py)"
	exit 4
fi

IBM_IMGS="${IBM_IMGS:-}" python3 "$(dirname "$0")/diff_ibm.py"

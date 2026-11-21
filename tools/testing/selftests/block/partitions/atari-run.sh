#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: ATARI_IMGS=<dir with *.img> ./atari-run.sh
#
# Builds the userspace Rust harness and the C oracle from the in-tree parser
# sources and compares them on the generated images. Unlike run.sh this test
# needs no root: the oracle is the real block/partitions/atari.c compiled in
# userspace, not the running kernel.

set -eu

if [ -z "${ATARI_IMGS:-}" ]; then
	echo "SKIP: set ATARI_IMGS to a directory of partition images (see gen_atari.py)"
	exit 4
fi

ATARI_IMGS="${ATARI_IMGS:-}" python3 "$(dirname "$0")/diff_atari.py"

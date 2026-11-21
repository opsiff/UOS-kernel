#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: OSF_IMGS=<dir with *.img> ./osf-run.sh
#
# Builds the userspace Rust harness and the C oracle from the in-tree parser
# sources and compares them on the generated images. Unlike run.sh this test
# needs no root: the oracle is the real block/partitions/osf.c compiled in
# userspace, not the running kernel.

set -eu

if [ -z "${OSF_IMGS:-}" ]; then
	echo "SKIP: set OSF_IMGS to a directory of partition images (see gen_osf.py)"
	exit 4
fi

OSF_IMGS="${OSF_IMGS:-}" python3 "$(dirname "$0")/diff_osf.py"

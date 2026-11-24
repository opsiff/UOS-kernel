#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: EFI_IMGS=<dir with *.img> ./efi-run.sh
#
# Builds the userspace Rust harness and the C oracle from the in-tree
# parser sources and compares them on the generated images. Unlike run.sh
# this test needs no root: the oracle is the real block/partitions/efi.c
# compiled in userspace, not the running kernel.

set -eu

if [ -z "${EFI_IMGS:-}" ]; then
	echo "SKIP: set EFI_IMGS to a directory of partition images (see gen_efi.py)"
	exit 4
fi

EFI_IMGS="${EFI_IMGS:-}" python3 "$(dirname "$0")/diff_efi.py"

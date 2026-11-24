# SPDX-License-Identifier: GPL-2.0
# Differential tests for the in-tree Rust partition parsers.
#
# run.sh compares the MS-DOS parser against the kernel's own parser and needs
# root (loop devices) and a set of images; without them it skips instead of
# failing. run_sysv68.sh compares the SYSV68 parser against a reference model
# and runs unprivileged.

TEST_PROGS := run.sh run_sgi.sh sun_run.sh run_sysv68.sh osf-run.sh atari-run.sh mac_run.sh cmdline-run.sh aix-run.sh ibm-run.sh efi-run.sh



include ../../lib.mk

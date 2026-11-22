#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# Usage: ./cmdline-run.sh            (run the differential, expect 0 mismatch)
#        MUTATE=1 ./cmdline-run.sh   (two-half mutation check, CHECKLIST 6)
#
# Builds the userspace Rust harness and the C oracle from the in-tree parser
# sources and compares them on the generated cases. Like the atari test this
# needs no root: the oracle is the real block/partitions/cmdline.c compiled in
# userspace, not the running kernel. Malformed inputs that crash the C oracle
# (unclosed '(' NULL dereference) are classified as the documented C-UB
# divergence class.

set -eu

DIR="$(cd "$(dirname "$0")" && pwd)"
SRCROOT="$(cd "$DIR/../../../../.." && pwd)"
RUSTC="${RUSTC:-rustc}"
CC="${CC:-gcc}"

# The harness needs edition 2024 plus #[unsafe(...)], so require rustc >= 1.85.
if ! command -v "$RUSTC" >/dev/null 2>&1 || \
	! "$RUSTC" --version 2>/dev/null | awk '{ split($2, v, "."); exit !(v[1] > 1 || (v[1] == 1 && v[2] >= 85)) }'; then
	echo "SKIP: rustc >= 1.85 required (found: $($RUSTC --version 2>/dev/null || echo none))"
	exit 4
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/cmdline-diff.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/oracle"
mkdir -p "$WORK/cases"

# The oracle is the in-tree cmdline.c, verified byte-identical at test time.
cp "$SRCROOT/block/partitions/cmdline.c" "$WORK/oracle/cmdline.c"
cmp "$SRCROOT/block/partitions/cmdline.c" "$WORK/oracle/cmdline.c"

$CC -O2 -Wall -Wextra -Wno-unused-parameter \
	-I "$DIR/cmdline_oracle" -I "$WORK/oracle" \
	"$WORK/oracle/cmdline.c" \
	"$DIR/cmdline_oracle/oracle.c" \
	"$DIR/cmdline_oracle/oracle-lib.c" \
	-o "$WORK/cmdline-oracle"

# The kernel crate stand-in, then the harness over the real parser file.
$RUSTC --edition 2024 --crate-name kernel --crate-type lib \
	-D warnings -D dangerous-implicit-autorefs -Dunsafe_op_in_unsafe_fn \
	"$DIR/cmdline_kernel_shim.rs" -o "$WORK/libkernel_shim.rlib"
$RUSTC --edition 2024 -D warnings -D dangerous-implicit-autorefs \
	-Dunsafe_op_in_unsafe_fn --extern kernel="$WORK/libkernel_shim.rlib" \
	"$DIR/cmdline_harness.rs" -o "$WORK/cmdline-harness"

python3 "$DIR/gen_cmdline.py" "$WORK/cases"

run_diff() {
	python3 "$DIR/diff_cmdline.py" --oracle "$WORK/cmdline-oracle" \
		--harness "$WORK/cmdline-harness" --cases "$WORK/cases"
}

if [ "${MUTATE:-0}" != "1" ]; then
	run_diff
	exit 0
fi

# Two-half mutation: first the mutated parser must produce mismatches, then
# the restored parser must reproduce zero. The in-tree file is backed up and
# restored with its sha256 verified.
RS="$SRCROOT/block/partitions/cmdline_rust.rs"
cp "$RS" "$WORK/cmdline_rust.rs.bak"
sha256sum "$RS" > "$WORK/sha.before"
sed -i 's/from += sub.size;/from += sub.size + 4096;/' "$RS"
$RUSTC --edition 2024 -D warnings -D dangerous-implicit-autorefs \
	-Dunsafe_op_in_unsafe_fn --extern kernel="$WORK/libkernel_shim.rlib" \
	"$DIR/cmdline_harness.rs" -o "$WORK/cmdline-harness"
echo "--- mutation half 1 (expect mismatches > 0) ---"
run_diff || true
mv "$WORK/cmdline_rust.rs.bak" "$RS"
sha256sum -c "$WORK/sha.before"
$RUSTC --edition 2024 -D warnings -D dangerous-implicit-autorefs \
	-Dunsafe_op_in_unsafe_fn --extern kernel="$WORK/libkernel_shim.rlib" \
	"$DIR/cmdline_harness.rs" -o "$WORK/cmdline-harness"
echo "--- mutation half 2 (restored, expect 0 mismatch) ---"
run_diff

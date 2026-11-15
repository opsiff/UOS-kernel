// SPDX-License-Identifier: GPL-2.0

//! Integer square root.
//!
//! Counterpart of C's `int_sqrt()` in `lib/math/int_sqrt.c`, declared in
//! `include/linux/math.h`. The C function is the shift-and-subtract
//! algorithm from Guy L. Steele; it is portable and has no architecture-specific
//! part, so this is an implementation rather than a wrapper.
//!
//! The loop is transcribed operation for operation. `__fls(x)` becomes
//! `usize::BITS - 1 - x.leading_zeros()` -- the same "index of the highest set
//! bit" quantity, and zero-free because the `x <= 1` case returns early.
//!
//! # Scope: 64-bit is complete, 32-bit keeps `int_sqrt64()` in C
//!
//! On 64-bit `int_sqrt64(u64)` is a `static inline` that casts to
//! `int_sqrt()` in `include/linux/math.h`, so it is covered for free.
//! On 32-bit it is a separate function in `lib/math/int_sqrt.c` with its own
//! `EXPORT_SYMBOL()`, and this series does not provide a 64-bit-input Rust
//! version. **So the replacement here is complete for 64-bit and partial for
//! 32-bit**: `int_sqrt64()` stays with C there.
//!
//! The impact is bounded and known -- seven call sites, all of them inside
//! argument expressions, none in a hot path:
//!
//! - `mlx90632_calc_temp_object_iteration()` in
//!   `drivers/iio/temperature/mlx90632.c`: 2 (nested)
//! - `mlx90635_calc_temp_object_iteration()` in
//!   `drivers/iio/temperature/mlx90635.c`: 2 (nested)
//! - `do_map_benchmark()` in `kernel/dma/map_benchmark.c`: 2
//! - `CEPH_LAT_METRIC_SHOW()` in `fs/ceph/debugfs.c`: 1
//!
//! `grep -rho 'int_sqrt64(' --include='*.c' . | wc -l` gives 8: the definition
//! plus these seven. Adding a Rust `int_sqrt64()` is a 32-bit-only follow-up,
//! not a precondition for the 64-bit replacement.
//!
//! # Removal path
//!
//! The implementation can be reclaimed, but **not the whole file**: both
//! `int_sqrt()` and, on 32-bit, `int_sqrt64()` in `lib/math/int_sqrt.c` are
//! exported with plain `EXPORT_SYMBOL()`, i.e. non-GPL. Rust can only emit
//! `EXPORT_SYMBOL_GPL` (`EXPORT_SYMBOL_RUST_GPL` in `rust/exports.c`), so those
//! two functions have to stay in C. Once the last C caller migrates,
//! `lib/math/int_sqrt.c` shrinks to the C implementation still present in
//! `lib/math/int_sqrt.c` -- the same boundary that keeps `lib/sort.c` alive.
//!
//! Note that the same directory splits both ways: `gcd` in `lib/math/gcd.c` and
//! `lcm()`/`lcm_not_zero()` in `lib/math/lcm.c` are `EXPORT_SYMBOL_GPL`, so
//! those two files can be deleted outright once their callers move;
//! `lib/math/int_sqrt.c` is `EXPORT_SYMBOL` and keeps a stub forever. Stating
//! the per-file export type is what decides which is which -- not the size of
//! the function.

/// Returns `floor(sqrt(x))`.
///
/// Counterpart of C's `int_sqrt()` in `lib/math/int_sqrt.c`.
///
/// # Examples
///
/// ```
/// assert_eq!(kernel::algo::int_sqrt::int_sqrt(0), 0);
/// assert_eq!(kernel::algo::int_sqrt::int_sqrt(15), 3);
/// assert_eq!(kernel::algo::int_sqrt::int_sqrt(16), 4);
/// ```
#[inline]
pub fn int_sqrt(x: usize) -> usize {
    if x <= 1 {
        return x;
    }

    // C: `m = 1UL << (__fls(x) & ~1UL)` -- largest power of four that is <= x.
    let mut m = 1usize << ((usize::BITS - 1 - x.leading_zeros()) & !1);
    let mut x = x;
    let mut y = 0usize;

    while m != 0 {
        let b = y.wrapping_add(m);

        y >>= 1;

        if x >= b {
            x -= b;
            y += m;
        }

        m >>= 2;
    }

    y
}

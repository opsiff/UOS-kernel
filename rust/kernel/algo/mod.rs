// SPDX-License-Identifier: GPL-2.0

//! Kernel-side algorithm implementations.
//!
//! What moves here is *where an algorithm is owned*, not who calls it: this
//! series converts no C call site and changes no exported symbol. The heapsort
//! is implemented here while `lib/sort.c` keeps the C ABI and its exports.
//!
//! | Module | C counterpart | Kind |
//! | --- | --- | --- |
//! | `sort` | `sort_r()` in `lib/sort.c` | Rust owns the algorithm; `kernel::sort` is the C-ABI facade |
//! | [`rcuref`] | `rcuref_get_slowpath()` / `rcuref_put_slowpath()` in `lib/rcuref.c` | Rust owns the slowpaths; `kernel::rcuref` is the C-ABI facade |
//! | [`cmpxchg_emu`] | `cmpxchg_emu_u8()` / `cmpxchg_emu_u16()` in `lib/cmpxchg-emu.c` | Rust owns the emulation; `kernel::cmpxchg_emu` is the C-ABI facade |
//! | [`blake2b`] | `blake2b_update()` / `blake2b_final()` in `lib/crypto/blake2b.c` | Rust owns the algorithm; `kernel::blake2b` is the C-ABI facade |
//! | [`sha3`] | `__sha3_update()` / `sha3_final()` / `shake_squeeze()` / `sha3_*()` / `shake*()` in `lib/crypto/sha3.c` | Rust owns the algorithm; `kernel::sha3` is the C-ABI facade |
//! | [`crc32table`] | `crc32_le()` / `crc32_be()` / `crc32c()` in `lib/crc/crc32-main.c` | Rust owns the tables; `kernel::crc32` is the C-ABI facade |
//! | [`xxhash`] | `xxh32()` / `xxh64()` / `xxh64_reset()` / `xxh64_update()` / `xxh64_digest()` in `lib/xxhash.c` | Rust owns the algorithm; `kernel::xxhash` is the C-ABI facade |
//! | [`bsearch`] | `bsearch()` in `lib/bsearch.c` | Rust implementation |
//! | [`gcd`] | `gcd()` in `lib/math/gcd.c` | Rust implementation |
//! | [`int_pow`] | `int_pow()` in `lib/math/int_pow.c` | Rust implementation |
//! | [`int_log`] | `intlog2()` / `intlog10()` in `lib/math/int_log.c` | Rust implementation |
//! | [`int_sqrt`] | `int_sqrt()` in `lib/math/int_sqrt.c` | Rust implementation |
//! | [`md5`] | `md5_*()` / `hmac_md5_*()` in `lib/crypto/md5.c` | Rust owns the algorithm; `kernel::md5` is the C-ABI facade |
//! | [`lcm`] | `lcm()` / `lcm_not_zero()` in `lib/math/lcm.c` | Rust implementation over [`gcd`] |
//! | [`polynomial`] | `polynomial_calc()` in `lib/math/polynomial.c` | Rust implementation |
//! | [`div64`] | `div64_u64()` / `div64_u64_rem()` / `iter_div_u64_rem()` / `mul_u64_add_u64_div_u64()` in `lib/math/div64.c` | Rust implementation; `kernel::math` is the C-ABI facade |
//! | [`hweight`] | `hweightN()` in `include/asm-generic/bitops/const_hweight.h` | intrinsic |
//! | bitrevtable | `byte_rev_table` in `lib/bitrev.c` | Rust owns the table; C inlines index it |
//!
//! `sort` is owned here and exposed through a C-ABI facade; [`bsearch`] and
//! [`hweight`] have no callable C counterpart, see their module documentation.
//!
//! # Scope
//!
//! The heapsort keeps the C algorithm's word-at-a-time swap and picks its chunk
//! type the same way `lib/sort.c` does (`#ifdef CONFIG_64BIT`), so 32-bit targets
//! would take the two-32-bit-transfers path rather than being excluded. Rust
//! support is opt-in per architecture (`HAVE_RUST`), and none of this code
//! depends on which architectures enable it.
//!
//! # Terminal blocker: export license granularity
//!
//! Rust does export symbols automatically -- `rust/exports.c` emits them from
//! the `rust_exports` section at link time -- but every one of them goes out as
//! `EXPORT_SYMBOL_GPL`, and that is deliberate rather than a missing feature
//! (`EXPORT_SYMBOL_RUST_GPL` in `rust/exports.c`; see the `export` macro in
//! `rust/macros/lib.rs`). The four sort entry points are exported with plain
//! `EXPORT_SYMBOL()` in `lib/sort.c`. Turning them GPL-only is a license-visible
//! change that belongs to upstream, not to an implementation move, so the
//! exports stay in C and the `extern "C"` facade in `kernel::sort` stays with
//! them.
//!
//! # Removal path
//!
//! The algorithm is owned by Rust now; `lib/sort.c` stays as the carrier of the
//! C ABI and of the `EXPORT_SYMBOL()`s -- permanently, because the export
//! mechanism available to Rust is GPL-only. Migrating call sites changes who
//! calls, not why that file exists. Each module documents the C code that *can*
//! still be reclaimed (bsearch, hweight, gcd).
//!
//! # Testing
//!
//! The KUnit cases below cover the three helper modules and are gated behind
//! `CONFIG_RUST_ALGO_KUNIT_TEST`. `sort` is covered by the differential harness
//! under `tools/testing/selftests/lib/sort/`, not by KUnit.

pub mod bsearch;
#[cfg(CONFIG_GENERIC_BITREVERSE)]
pub mod bitrevtable;
#[cfg(CONFIG_CRYPTO_LIB_BLAKE2B)]
pub mod blake2b;
pub mod cmpxchg_emu;
#[cfg(CONFIG_CRC32)]
pub mod crc32table;
pub mod div64;
pub mod gcd;
pub mod hweight;
pub mod int_log;
pub mod int_pow;
pub mod int_sqrt;
pub mod lcm;
#[cfg(CONFIG_CRYPTO_LIB_MD5)]
pub mod md5;
pub mod polynomial;
pub mod rcuref;
#[cfg(CONFIG_CRYPTO_LIB_SHA3)]
pub mod sha3;
#[cfg(CONFIG_CRYPTO_LIB_SM3)]
pub mod sm3;
#[cfg(CONFIG_XXHASH)]
pub mod xxhash;

// C reaches this module only through the `extern "C"` symbols in
// `kernel::sort`, never through the Rust API, so it stays crate-private.
pub(crate) mod sort;

#[cfg(CONFIG_RUST_ALGO_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_algo)]
mod tests {
    use super::*;

    #[test]
    fn hweight_basic() {
        assert_eq!(hweight::hweight8(0), 0);
        assert_eq!(hweight::hweight8(0xff), 8);
        assert_eq!(hweight::hweight8(0b1011_0001), 4);
        assert_eq!(hweight::hweight16(0xffff), 16);
        assert_eq!(hweight::hweight32(0x8000_0001), 2);
        assert_eq!(hweight::hweight64(u64::MAX), 64);
        assert_eq!(hweight::hweight64(0), 0);
    }

    #[test]
    fn hweight_const_eval() {
        const HS: u32 = hweight::hweight8(0b0101_0101);
        assert_eq!(HS, 4);
        const HG: u32 = hweight::hweight64(0xffff_0000_0000_ffff);
        assert_eq!(HG, 32);
    }

    #[test]
    fn gcd_basic() {
        assert_eq!(gcd::gcd(12, 18), 6);
        assert_eq!(gcd::gcd(18, 12), 6);
        assert_eq!(gcd::gcd(0, 5), 5);
        assert_eq!(gcd::gcd(5, 0), 5);
        assert_eq!(gcd::gcd(0, 0), 0);
        assert_eq!(gcd::gcd(17, 13), 1);
        assert_eq!(gcd::gcd(1 << 40, 1 << 39), 1 << 39);
    }

    #[test]
    fn bsearch_found_and_missing() {
        let haystack = [1u32, 3, 5, 7, 9];
        assert_eq!(bsearch::bsearch_by(&haystack, |v| v.cmp(&5)), Ok(2));
        assert_eq!(bsearch::bsearch_by(&haystack, |v| v.cmp(&1)), Ok(0));
        assert_eq!(bsearch::bsearch_by(&haystack, |v| v.cmp(&4)), Err(2));
        assert_eq!(bsearch::bsearch_by(&haystack, |v| v.cmp(&0)), Err(0));
        assert_eq!(bsearch::bsearch_by(&haystack, |v| v.cmp(&10)), Err(5));

        let empty: [u32; 0] = [];
        assert_eq!(bsearch::bsearch_by(&empty, |v| v.cmp(&1)), Err(0));
    }

    #[test]
    fn bsearch_by_key() {
        struct Item {
            key: u32,
            _payload: u32,
        }

        let haystack = [
            Item { key: 2, _payload: 0 },
            Item { key: 4, _payload: 0 },
            Item { key: 8, _payload: 0 },
        ];
        let cmp = |item: &Item, key: &u32| item.key.cmp(key);
        assert_eq!(bsearch::bsearch_by_key(&haystack, &4, cmp), Ok(1));
        assert_eq!(bsearch::bsearch_by_key(&haystack, &5, cmp), Err(2));
    }

    #[test]
    fn int_sqrt_basic() {
        assert_eq!(int_sqrt::int_sqrt(0), 0);
        assert_eq!(int_sqrt::int_sqrt(1), 1);
        assert_eq!(int_sqrt::int_sqrt(2), 1);
        assert_eq!(int_sqrt::int_sqrt(3), 1);
        assert_eq!(int_sqrt::int_sqrt(4), 2);
        assert_eq!(int_sqrt::int_sqrt(15), 3);
        assert_eq!(int_sqrt::int_sqrt(16), 4);
        assert_eq!(int_sqrt::int_sqrt(17), 4);
    }

    #[test]
    fn int_sqrt_boundaries() {
        // The largest exact square that fits, and its neighbourhood.
        let r = int_sqrt::int_sqrt(usize::MAX);
        assert_eq!(r, (1usize << (usize::BITS / 2)) - 1);
        assert_eq!(int_sqrt::int_sqrt(r * r), r);
        assert_eq!(int_sqrt::int_sqrt(r * r - 1), r - 1);
        assert_eq!(int_sqrt::int_sqrt(usize::MAX), r);
    }

    #[test]
    fn lcm_basic() {
        assert_eq!(lcm::lcm(4, 6), 12);
        assert_eq!(lcm::lcm(6, 4), 12);
        assert_eq!(lcm::lcm(21, 6), 42);
        assert_eq!(lcm::lcm(7, 13), 91);
        assert_eq!(lcm::lcm(1, 1), 1);
    }

    #[test]
    fn lcm_zero_and_overflow() {
        assert_eq!(lcm::lcm(0, 6), 0);
        assert_eq!(lcm::lcm(6, 0), 0);
        assert_eq!(lcm::lcm(0, 0), 0);
        // Coprime operands whose product overflows: C wraps, so must we.
        let a = usize::MAX;
        let b = usize::MAX - 2; // gcd(a, b) == 1
        assert_eq!(lcm::lcm(a, b), a.wrapping_mul(b));
    }

    #[test]
    fn lcm_not_zero_basic() {
        assert_eq!(lcm::lcm_not_zero(4, 6), 12);
        assert_eq!(lcm::lcm_not_zero(0, 6), 6);
        assert_eq!(lcm::lcm_not_zero(6, 0), 6);
        assert_eq!(lcm::lcm_not_zero(0, 0), 0);
    }

    #[test]
    fn polynomial_calc_basic() {
        use polynomial::{polynomial_calc, PolynomialTerm};

        // 2 * x^2 + 3 * x + 4, all dividers 1.
        let terms = [
            PolynomialTerm {
                deg: 2,
                coef: 2,
                divider: 1,
                divider_leftover: 1,
            },
            PolynomialTerm {
                deg: 1,
                coef: 3,
                divider: 1,
                divider_leftover: 1,
            },
            PolynomialTerm {
                deg: 0,
                coef: 4,
                divider: 1,
                divider_leftover: 1,
            },
        ];
        assert_eq!(polynomial_calc(&terms, 1, 10), 234);
        assert_eq!(polynomial_calc(&terms, 1, 0), 4);
        // 2 * (-1)^2 + 3 * (-1) + 4 = 3.
        assert_eq!(polynomial_calc(&terms, 1, -1), 3);
        // C: `total_divider ?: 1` - a zero divider means 1.
        assert_eq!(polynomial_calc(&terms, 0, 2), 18);

        // Per-step divider: x / 2.
        let step = [
            PolynomialTerm {
                deg: 1,
                coef: 1,
                divider: 2,
                divider_leftover: 1,
            },
            PolynomialTerm {
                deg: 0,
                coef: 0,
                divider: 1,
                divider_leftover: 1,
            },
        ];
        assert_eq!(polynomial_calc(&step, 1, 100), 50);

        // divider_leftover: (100/500) * x^2 = x^2 / 5.
        let leftover = [
            PolynomialTerm {
                deg: 2,
                coef: 100,
                divider: 10,
                divider_leftover: 5,
            },
            PolynomialTerm {
                deg: 0,
                coef: 0,
                divider: 1,
                divider_leftover: 1,
            },
        ];
        assert_eq!(polynomial_calc(&leftover, 1, 30), 180);

        // Zero-coefficient high-degree term is inert.
        let zero = [
            PolynomialTerm {
                deg: 2,
                coef: 0,
                divider: 1,
                divider_leftover: 1,
            },
            PolynomialTerm {
                deg: 1,
                coef: 4,
                divider: 1,
                divider_leftover: 1,
            },
            PolynomialTerm {
                deg: 0,
                coef: 1,
                divider: 1,
                divider_leftover: 1,
            },
        ];
        assert_eq!(polynomial_calc(&zero, 1, 10), 41);
    }

    #[test]
    fn int_pow_basic() {
        assert_eq!(int_pow::int_pow(2, 10), 1024);
        assert_eq!(int_pow::int_pow(2, 0), 1);
        assert_eq!(int_pow::int_pow(0, 0), 1);
        assert_eq!(int_pow::int_pow(0, 5), 0);
        assert_eq!(int_pow::int_pow(2, 64), 0); // wraps
        assert_eq!(int_pow::int_pow(3, 5), 243);
    }

    #[test]
    fn intlog2_basic() {
        assert_eq!(int_log::intlog2(1), 0);
        assert_eq!(int_log::intlog2(8), 3 << 24);
        assert_eq!(int_log::intlog2(9), 0x032b8000);
        assert_eq!(int_log::intlog2(0xffffffff), 0x1fffffff);
    }

    #[test]
    fn intlog10_basic() {
        assert_eq!(int_log::intlog10(1), 0);
        assert_eq!(int_log::intlog10(10), 0x01000009);
        assert_eq!(int_log::intlog10(1000), 0x0300001b);
        assert_eq!(int_log::intlog10(0xffffffff), 0x09a209a7);
    }

    #[test]
    fn div64_u64_basic() {
        assert_eq!(div64::div64_u64(100, 7), 14);
        assert_eq!(div64::div64_u64(0, 5), 0);
        assert_eq!(div64::div64_u64(u64::MAX, 2), 9_223_372_036_854_775_807);
        assert_eq!(div64::div64_u64(u64::MAX, u64::MAX), 1);
    }

    #[test]
    fn div64_u64_rem_basic() {
        let mut rem = 0;
        assert_eq!(div64::div64_u64_rem(100, 7, &mut rem), 14);
        assert_eq!(rem, 2);
        assert_eq!(div64::div64_u64_rem(100, 100, &mut rem), 1);
        assert_eq!(rem, 0);
        assert_eq!(div64::div64_u64_rem(50, 100, &mut rem), 0);
        assert_eq!(rem, 50);
    }

    #[test]
    fn iter_div_u64_rem_basic() {
        let mut rem = 0;
        assert_eq!(div64::iter_div_u64_rem(100, 7, &mut rem), 14);
        assert_eq!(rem, 2);
        assert_eq!(div64::iter_div_u64_rem(100, 100, &mut rem), 1);
        assert_eq!(rem, 0);
        assert_eq!(div64::iter_div_u64_rem(50, 100, &mut rem), 0);
        assert_eq!(rem, 50);
    }

    #[test]
    fn mul_u64_add_u64_div_u64_basic() {
        assert_eq!(div64::mul_u64_add_u64_div_u64(10, 20, 0, 3), 66);
        assert_eq!(div64::mul_u64_add_u64_div_u64(10, 20, 5, 3), 68);
        assert_eq!(div64::mul_u64_add_u64_div_u64(0, u64::MAX, 0, 3), 0);
        // Product overflows u64, so the result saturates.
        assert_eq!(div64::mul_u64_add_u64_div_u64(1, u64::MAX, 1, 1), u64::MAX);
        // A 128-bit intermediate whose quotient still fits.
        assert_eq!(
            div64::mul_u64_add_u64_div_u64(u64::MAX, u64::MAX, 0, u64::MAX),
            u64::MAX
        );
    }

    #[cfg(CONFIG_CRC32)]
    #[test]
    fn crc32_le_check() {
        // CRC-32/ISO-HDLC check value for "123456789".
        assert_eq!(
            !crc32table::crc32_le_base(0xffff_ffff, b"123456789"),
            0xcbf43926
        );
    }

    #[cfg(CONFIG_CRC32)]
    #[test]
    fn crc32_be_check() {
        // CRC-32/BZIP2 check value for "123456789".
        assert_eq!(
            !crc32table::crc32_be_base(0xffff_ffff, b"123456789"),
            0xfc891918
        );
    }

    #[cfg(CONFIG_CRC32)]
    #[test]
    fn crc32c_check() {
        // CRC-32C (Castagnoli) check value for "123456789".
        assert_eq!(
            !crc32table::crc32c_base(0xffff_ffff, b"123456789"),
            0xe3069283
        );
    }

    #[cfg(CONFIG_XXHASH)]
    #[test]
    fn xxh64_check() {
        // crypto/testmgr.h xxhash64_tv_template: seed 0, empty input.
        assert_eq!(xxhash::xxh64(b"", 0), 0xef46_db37_51d8_e999);
        // Same template: seed 0x9e3779b1, 14-byte input.
        let v14 = [
            0x40, 0x8b, 0xb8, 0x41, 0xe4, 0x42, 0x15, 0x2d, 0x88, 0xc7, 0x9a, 0x09, 0x1a, 0x9b,
        ];
        assert_eq!(xxhash::xxh64(&v14, 0x9e37_79b1), 0x641c_e237_8efe_cda4);
    }

    #[cfg(CONFIG_XXHASH)]
    #[test]
    fn xxh64_stream_check() {
        // The streaming API must agree with the one-shot API across the
        // 32-byte buffer boundary.
        let mut data = [0u8; 300];
        let mut i = 0;
        while i < data.len() {
            data[i] = (i % 256) as u8;
            i += 1;
        }
        let mut state = unsafe { core::mem::zeroed::<xxhash::Xxh64State>() };
        xxhash::xxh64_reset(&mut state, 0x9e37_79b1);
        xxhash::xxh64_update(&mut state, &data[..31]);
        xxhash::xxh64_update(&mut state, &data[31..]);
        assert_eq!(
            xxhash::xxh64_digest(&state),
            xxhash::xxh64(&data, 0x9e37_79b1)
        );
    }

    #[test]
    fn rcuref_get_put_lifecycle() {
        use crate::sync::atomic::{Atomic, Relaxed};
        use rcuref::{get_slowpath, put_slowpath, DEAD, NOREF, ONEREF};

        // A valid counter: the get slowpath accepts and leaves it alone.
        let a = Atomic::new(ONEREF as i32);
        assert!(get_slowpath(&a));
        assert_eq!(a.load(Relaxed), ONEREF as i32);

        // NOREF counter: the put slowpath claims the last reference and
        // marks the counter dead.
        let a = Atomic::new(NOREF as i32);
        assert!(put_slowpath(&a, NOREF));
        assert_eq!(a.load(Relaxed), DEAD as i32);
    }

    #[test]
    fn rcuref_get_after_dead() {
        use crate::sync::atomic::{Atomic, Relaxed};
        use rcuref::{get_slowpath, DEAD, RELEASED};

        // Any dead-zone value makes the get fail and restores the DEAD
        // marker.
        let a = Atomic::new(RELEASED as i32);
        assert!(!get_slowpath(&a));
        assert_eq!(a.load(Relaxed), DEAD as i32);
    }

    #[test]
    fn rcuref_put_saturated_and_lost_race() {
        use crate::sync::atomic::{Atomic, Relaxed};
        use rcuref::{put_slowpath, NOREF, RELEASED, SATURATED};

        // A put on a saturated counter fails and restores the marker.
        let a = Atomic::new(SATURATED as i32);
        assert!(!put_slowpath(&a, SATURATED - 1));
        assert_eq!(a.load(Relaxed), SATURATED as i32);

        // The last-reference transition lost the race: the caller passed
        // NOREF but a concurrent get already elevated the counter, so the
        // compare-exchange fails and the counter stays untouched.
        let a = Atomic::new(RELEASED as i32);
        assert!(!put_slowpath(&a, NOREF));
        assert_eq!(a.load(Relaxed), RELEASED as i32);
    }

    #[test]
    fn cmpxchg_u8_success_and_mismatch() {
        let mut word: u32 = 0;
        let p = core::ptr::addr_of_mut!(word).cast::<u8>();
        let init: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];
        for i in 0..4usize {
            word = u32::from_ne_bytes(init);

            // SAFETY: p.add(i) stays inside the live 4-byte word; the
            // emulation accesses the word atomically, as its contract
            // requires.
            let ret = unsafe { cmpxchg_emu::cmpxchg_u8(p.add(i), init[i] as usize, 0x77) };
            assert_eq!(ret, init[i] as usize);
            let mut expected = init;
            expected[i] = 0x77;
            assert_eq!(word, u32::from_ne_bytes(expected));

            // Mismatch: the byte keeps its value and the word is untouched.
            word = u32::from_ne_bytes(init);

            // SAFETY: as above.
            let ret = unsafe { cmpxchg_emu::cmpxchg_u8(p.add(i), (init[i] ^ 0xff) as usize, 0x77) };
            assert_eq!(ret, init[i] as usize);
            assert_eq!(word, u32::from_ne_bytes(init));

            // Full-width old whose low byte matches: the C compares at full
            // width, so this must not write, and the byte value comes back.
            word = u32::from_ne_bytes(init);

            // SAFETY: as above.
            let ret = unsafe { cmpxchg_emu::cmpxchg_u8(p.add(i), 0x100 | init[i] as usize, 0x77) };
            assert_eq!(ret, init[i] as usize);
            assert_eq!(word, u32::from_ne_bytes(init));
        }
    }

    #[test]
    fn cmpxchg_u16_success_and_mismatch() {
        let mut word: u32 = 0;
        let p = core::ptr::addr_of_mut!(word).cast::<u16>();
        let init: [u16; 2] = [0xaabb, 0xccdd];
        // Build the word from the halfwords' native-endian bytes, so the
        // layout matches on every endianness (to_ne_bytes addresses the
        // same bytes the emulation's view does).
        let init_word = {
            let [b0, b1] = [init[0].to_ne_bytes(), init[1].to_ne_bytes()];
            u32::from_ne_bytes([b0[0], b0[1], b1[0], b1[1]])
        };
        for i in 0..2usize {
            word = init_word;

            // SAFETY: p.add(i) stays inside the live 4-byte word; the
            // emulation accesses the word atomically, as its contract
            // requires.  The unaligned-pointer warning path is not
            // exercised: it would trip the suite's warning bookkeeping; the
            // differential harness covers it.
            let ret = unsafe { cmpxchg_emu::cmpxchg_u16(p.add(i), init[i] as usize, 0x1234) };
            assert_eq!(ret, init[i] as usize);
            let mut expected = init;
            expected[i] = 0x1234;
            let expected_word = {
                let [b0, b1] = [expected[0].to_ne_bytes(), expected[1].to_ne_bytes()];
                u32::from_ne_bytes([b0[0], b0[1], b1[0], b1[1]])
            };
            assert_eq!(word, expected_word);

            // Mismatch: the halfword keeps its value and the word is
            // untouched.
            word = init_word;

            // SAFETY: as above.
            let ret =
                unsafe { cmpxchg_emu::cmpxchg_u16(p.add(i), (init[i] ^ 0xffff) as usize, 0x1234) };
            assert_eq!(ret, init[i] as usize);
            assert_eq!(word, init_word);
        }
    }
}

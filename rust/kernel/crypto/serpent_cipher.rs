// SPDX-License-Identifier: GPL-2.0

//! Serpent generic cipher module crate for RFC-006. Registers the
//! "serpent" cipher (driver "serpent-generic", priority 100), mirroring
//! crypto/serpent_generic.c (__serpent_setkey at :269-449, the
//! __serpent_setkey_sbox S-box pass at :228-267, __serpent_encrypt at
//! :458-507, __serpent_decrypt at :517-566, srp_alg at :576-590), the
//! RUST=n fallback. The C file keeps its four EXPORT_SYMBOL_GPL
//! functions for the x86 SSE2/AVX/AVX2 glue
//! (arch/x86/crypto/serpent_sse2_glue.c, serpent_avx_glue.c and
//! serpent_avx2_glue.c) and compiles only the registration block out
//! when CONFIG_CRYPTO_SERPENT_RUST is set, so the cipher registers
//! exactly once per kernel. The crypto/serpent_generic.c line numbers
//! below use the upstream (pre-guard) numbering of the baseline tree.

use kernel::{bindings, prelude::*};

// PHI (crypto/serpent_generic.c:22), the key schedule golden ratio.
const PHI: u32 = 0x9e3779b9;

const SERPENT_BLOCK_SIZE: usize = 16;
// crypto/serpent.h: SERPENT_MIN_KEY_SIZE is 0 in C, keys of 0..32 bytes
// are all accepted by the algorithm.
const SERPENT_MIN_KEY_SIZE: usize = 0;
const SERPENT_MAX_KEY_SIZE: usize = 32;
const SERPENT_EXPKEY_WORDS: usize = 132;

// keyiter (crypto/serpent_generic.c:24-25): one round of the key
// expansion. a is read by value, b accumulates and is written back to
// both the caller register and k[out].
fn keyiter(a: u32, b: &mut u32, c: u32, d: u32, i: u32, out: &mut u32) {
    *b ^= d;
    *b ^= c;
    *b ^= a;
    *b ^= PHI ^ i;
    *b = (*b).rotate_left(11);
    *out = *b;
}

// storekeys / loadkeys / store_and_load_keys
// (crypto/serpent_generic.c:27-34): the sbox pass moves four words at
// a time inside expkey, with signed offsets relative to a moving base.
fn store_keys(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    k: &mut [u32; SERPENT_EXPKEY_WORDS],
    base: isize,
    s: isize,
) {
    let ks = (base + s) as usize;
    k[ks] = *x0;
    k[ks + 1] = *x1;
    k[ks + 2] = *x2;
    k[ks + 3] = *x3;
}

fn load_keys(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    k: &mut [u32; SERPENT_EXPKEY_WORDS],
    base: isize,
    l: isize,
) {
    let kl = (base + l) as usize;
    *x0 = k[kl];
    *x1 = k[kl + 1];
    *x2 = k[kl + 2];
    *x3 = k[kl + 3];
}

fn store_and_load(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    k: &mut [u32; SERPENT_EXPKEY_WORDS],
    base: isize,
    s: isize,
    l: isize,
) {
    store_keys(x0, x1, x2, x3, k, base, s);
    load_keys(x0, x1, x2, x3, k, base, l);
}

// S0 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s0(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x3;
    *x3 |= *x0;
    *x0 ^= *x4;
    *x4 ^= *x2;
    *x4 = !*x4;
    *x3 ^= *x1;
    *x1 &= *x0;
    *x1 ^= *x4;
    *x2 ^= *x0;
    *x0 ^= *x3;
    *x4 |= *x0;
    *x0 ^= *x2;
    *x2 &= *x1;
    *x3 ^= *x2;
    *x1 = !*x1;
    *x2 ^= *x4;
    *x1 ^= *x2;
}

// S1 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s1(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x1;
    *x1 ^= *x0;
    *x0 ^= *x3;
    *x3 = !*x3;
    *x4 &= *x1;
    *x0 |= *x1;
    *x3 ^= *x2;
    *x0 ^= *x3;
    *x1 ^= *x3;
    *x3 ^= *x4;
    *x1 |= *x4;
    *x4 ^= *x2;
    *x2 &= *x0;
    *x2 ^= *x1;
    *x1 |= *x0;
    *x0 = !*x0;
    *x0 ^= *x2;
    *x4 ^= *x1;
}

// S2 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s2(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x3 = !*x3;
    *x1 ^= *x0;
    *x4 = *x0;
    *x0 &= *x2;
    *x0 ^= *x3;
    *x3 |= *x4;
    *x2 ^= *x1;
    *x3 ^= *x1;
    *x1 &= *x0;
    *x0 ^= *x2;
    *x2 &= *x3;
    *x3 |= *x1;
    *x0 = !*x0;
    *x3 ^= *x0;
    *x4 ^= *x0;
    *x0 ^= *x2;
    *x1 |= *x2;
}

// S3 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s3(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x1;
    *x1 ^= *x3;
    *x3 |= *x0;
    *x4 &= *x0;
    *x0 ^= *x2;
    *x2 ^= *x1;
    *x1 &= *x3;
    *x2 ^= *x3;
    *x0 |= *x4;
    *x4 ^= *x3;
    *x1 ^= *x0;
    *x0 &= *x3;
    *x3 &= *x4;
    *x3 ^= *x2;
    *x4 |= *x1;
    *x2 &= *x1;
    *x4 ^= *x3;
    *x0 ^= *x3;
    *x3 ^= *x2;
}

// S4 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s4(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x3;
    *x3 &= *x0;
    *x0 ^= *x4;
    *x3 ^= *x2;
    *x2 |= *x4;
    *x0 ^= *x1;
    *x4 ^= *x3;
    *x2 |= *x0;
    *x2 ^= *x1;
    *x1 &= *x0;
    *x1 ^= *x4;
    *x4 &= *x2;
    *x2 ^= *x3;
    *x4 ^= *x0;
    *x3 |= *x1;
    *x1 = !*x1;
    *x3 ^= *x0;
}

// S5 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s5(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x1;
    *x1 |= *x0;
    *x2 ^= *x1;
    *x3 = !*x3;
    *x4 ^= *x0;
    *x0 ^= *x2;
    *x1 &= *x4;
    *x4 |= *x3;
    *x4 ^= *x0;
    *x0 &= *x3;
    *x1 ^= *x3;
    *x3 ^= *x2;
    *x0 ^= *x1;
    *x2 &= *x4;
    *x1 ^= *x2;
    *x2 &= *x0;
    *x3 ^= *x2;
}

// S6 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s6(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x1;
    *x3 ^= *x0;
    *x1 ^= *x2;
    *x2 ^= *x0;
    *x0 &= *x3;
    *x1 |= *x3;
    *x4 = !*x4;
    *x0 ^= *x1;
    *x1 ^= *x2;
    *x3 ^= *x4;
    *x4 ^= *x0;
    *x2 &= *x0;
    *x4 ^= *x1;
    *x2 ^= *x3;
    *x3 &= *x1;
    *x3 ^= *x0;
    *x1 ^= *x2;
}

// S7 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn s7(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x1 = !*x1;
    *x4 = *x1;
    *x0 = !*x0;
    *x1 &= *x2;
    *x1 ^= *x3;
    *x3 |= *x4;
    *x4 ^= *x2;
    *x2 ^= *x3;
    *x3 ^= *x0;
    *x0 |= *x1;
    *x2 &= *x0;
    *x0 ^= *x4;
    *x4 ^= *x3;
    *x3 &= *x0;
    *x4 ^= *x1;
    *x2 ^= *x4;
    *x3 ^= *x1;
    *x4 |= *x0;
    *x4 ^= *x1;
}

// SI0 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si0(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x3;
    *x1 ^= *x0;
    *x3 |= *x1;
    *x4 ^= *x1;
    *x0 = !*x0;
    *x2 ^= *x3;
    *x3 ^= *x0;
    *x0 &= *x1;
    *x0 ^= *x2;
    *x2 &= *x3;
    *x3 ^= *x4;
    *x2 ^= *x3;
    *x1 ^= *x3;
    *x3 &= *x0;
    *x1 ^= *x0;
    *x0 ^= *x2;
    *x4 ^= *x3;
}

// SI1 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si1(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x1 ^= *x3;
    *x4 = *x0;
    *x0 ^= *x2;
    *x2 = !*x2;
    *x4 |= *x1;
    *x4 ^= *x3;
    *x3 &= *x1;
    *x1 ^= *x2;
    *x2 &= *x4;
    *x4 ^= *x1;
    *x1 |= *x3;
    *x3 ^= *x0;
    *x2 ^= *x0;
    *x0 |= *x4;
    *x2 ^= *x4;
    *x1 ^= *x0;
    *x4 ^= *x1;
}

// SI2 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si2(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x2 ^= *x1;
    *x4 = *x3;
    *x3 = !*x3;
    *x3 |= *x2;
    *x2 ^= *x4;
    *x4 ^= *x0;
    *x3 ^= *x1;
    *x1 |= *x2;
    *x2 ^= *x0;
    *x1 ^= *x4;
    *x4 |= *x3;
    *x2 ^= *x3;
    *x4 ^= *x2;
    *x2 &= *x1;
    *x2 ^= *x3;
    *x3 ^= *x4;
    *x4 ^= *x0;
}

// SI3 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si3(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x2 ^= *x1;
    *x4 = *x1;
    *x1 &= *x2;
    *x1 ^= *x0;
    *x0 |= *x4;
    *x4 ^= *x3;
    *x0 ^= *x3;
    *x3 |= *x1;
    *x1 ^= *x2;
    *x1 ^= *x3;
    *x0 ^= *x2;
    *x2 ^= *x3;
    *x3 &= *x1;
    *x1 ^= *x0;
    *x0 &= *x2;
    *x4 ^= *x3;
    *x3 ^= *x0;
    *x0 ^= *x1;
}

// SI4 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si4(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x2 ^= *x3;
    *x4 = *x0;
    *x0 &= *x1;
    *x0 ^= *x2;
    *x2 |= *x3;
    *x4 = !*x4;
    *x1 ^= *x0;
    *x0 ^= *x2;
    *x2 &= *x4;
    *x2 ^= *x0;
    *x0 |= *x4;
    *x0 ^= *x3;
    *x3 &= *x2;
    *x4 ^= *x3;
    *x3 ^= *x1;
    *x1 &= *x0;
    *x4 ^= *x1;
    *x0 ^= *x3;
}

// SI5 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si5(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x1;
    *x1 |= *x2;
    *x2 ^= *x4;
    *x1 ^= *x3;
    *x3 &= *x4;
    *x2 ^= *x3;
    *x3 |= *x0;
    *x0 = !*x0;
    *x3 ^= *x2;
    *x2 |= *x0;
    *x4 ^= *x1;
    *x2 ^= *x4;
    *x4 &= *x0;
    *x0 ^= *x1;
    *x1 ^= *x3;
    *x0 &= *x2;
    *x2 ^= *x3;
    *x0 ^= *x2;
    *x2 ^= *x4;
    *x4 ^= *x3;
}

// SI6 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si6(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x0 ^= *x2;
    *x4 = *x0;
    *x0 &= *x3;
    *x2 ^= *x3;
    *x0 ^= *x2;
    *x3 ^= *x1;
    *x2 |= *x4;
    *x2 ^= *x3;
    *x3 &= *x0;
    *x0 = !*x0;
    *x3 ^= *x1;
    *x1 &= *x2;
    *x4 ^= *x0;
    *x3 ^= *x4;
    *x4 ^= *x2;
    *x0 ^= *x1;
    *x2 ^= *x0;
}

// SI7 (crypto/serpent_generic.c S-box macro), the five-word form used
// by the sbox pass and the round functions.
fn si7(x0: &mut u32, x1: &mut u32, x2: &mut u32, x3: &mut u32, x4: &mut u32) {
    *x4 = *x3;
    *x3 &= *x0;
    *x0 ^= *x2;
    *x2 |= *x4;
    *x4 ^= *x1;
    *x0 = !*x0;
    *x1 |= *x3;
    *x4 ^= *x0;
    *x0 &= *x2;
    *x0 ^= *x1;
    *x1 &= *x2;
    *x3 ^= *x2;
    *x4 ^= *x3;
    *x2 &= *x3;
    *x3 |= *x0;
    *x1 ^= *x4;
    *x3 ^= *x4;
    *x4 &= *x0;
    *x4 ^= *x2;
}

// K (crypto/serpent_generic.c:36-39): the plain round-key mix.
fn k_xor(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    key: &[u32; SERPENT_EXPKEY_WORDS],
    i: usize,
) {
    *x3 ^= key[4 * i + 3];
    *x2 ^= key[4 * i + 2];
    *x1 ^= key[4 * i + 1];
    *x0 ^= key[4 * i + 0];
}

// LK (crypto/serpent_generic.c:41-51): the linear transform after a
// forward S-box round.
fn lk(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    x4: &mut u32,
    key: &[u32; SERPENT_EXPKEY_WORDS],
    i: usize,
) {
    *x0 = x0.rotate_left(13);
    *x2 = x2.rotate_left(3);
    *x1 ^= *x0;
    *x4 = *x0 << 3;
    *x3 ^= *x2;
    *x1 ^= *x2;
    *x1 = x1.rotate_left(1);
    *x3 ^= *x4;
    *x3 = x3.rotate_left(7);
    *x4 = *x1;
    *x0 ^= *x1;
    *x4 <<= 7;
    *x2 ^= *x3;
    *x0 ^= *x3;
    *x2 ^= *x4;
    *x3 ^= key[4 * i + 3];
    *x1 ^= key[4 * i + 1];
    *x0 = x0.rotate_left(5);
    *x2 = x2.rotate_left(22);
    *x0 ^= key[4 * i + 0];
    *x2 ^= key[4 * i + 2];
}

// KL (crypto/serpent_generic.c:53-61): the inverse linear transform of
// the decrypt rounds.
fn kl(
    x0: &mut u32,
    x1: &mut u32,
    x2: &mut u32,
    x3: &mut u32,
    x4: &mut u32,
    key: &[u32; SERPENT_EXPKEY_WORDS],
    i: usize,
) {
    *x0 ^= key[4 * i + 0];
    *x1 ^= key[4 * i + 1];
    *x2 ^= key[4 * i + 2];
    *x3 ^= key[4 * i + 3];
    *x0 = x0.rotate_right(5);
    *x2 = x2.rotate_right(22);
    *x4 = *x1;
    *x2 ^= *x3;
    *x0 ^= *x3;
    *x4 <<= 7;
    *x0 ^= *x1;
    *x1 = x1.rotate_right(1);
    *x2 ^= *x4;
    *x3 = x3.rotate_right(7);
    *x4 = *x0 << 3;
    *x1 ^= *x0;
    *x3 ^= *x4;
    *x0 = x0.rotate_right(13);
    *x1 ^= *x2;
    *x3 ^= *x2;
    *x2 = x2.rotate_right(3);
}

// __serpent_setkey_sbox (crypto/serpent_generic.c:228-267). The C marks
// this part noinline because both gcc and clang have misoptimized it in
// the past with horrible stack spills; inline(never) keeps the same
// shape here.
#[inline(never)]
fn serpent_setkey_sbox(
    r0: u32,
    r1: u32,
    r2: u32,
    r3: u32,
    r4: u32,
    k: &mut [u32; SERPENT_EXPKEY_WORDS],
) {
    let mut r0 = r0;
    let mut r1 = r1;
    let mut r2 = r2;
    let mut r3 = r3;
    let mut r4 = r4;
    let mut base: isize = 100;
    s3(&mut r3, &mut r4, &mut r0, &mut r1, &mut r2); // crypto/serpent_generic.c:232
    store_and_load(&mut r1, &mut r2, &mut r4, &mut r3, k, base, 28, 24);
    s4(&mut r1, &mut r2, &mut r4, &mut r3, &mut r0); // crypto/serpent_generic.c:233
    store_and_load(&mut r2, &mut r4, &mut r3, &mut r0, k, base, 24, 20);
    s5(&mut r2, &mut r4, &mut r3, &mut r0, &mut r1); // crypto/serpent_generic.c:234
    store_and_load(&mut r1, &mut r2, &mut r4, &mut r0, k, base, 20, 16);
    s6(&mut r1, &mut r2, &mut r4, &mut r0, &mut r3); // crypto/serpent_generic.c:235
    store_and_load(&mut r4, &mut r3, &mut r2, &mut r0, k, base, 16, 12);
    s7(&mut r4, &mut r3, &mut r2, &mut r0, &mut r1); // crypto/serpent_generic.c:236
    store_and_load(&mut r1, &mut r2, &mut r0, &mut r4, k, base, 12, 8);
    s0(&mut r1, &mut r2, &mut r0, &mut r4, &mut r3); // crypto/serpent_generic.c:237
    store_and_load(&mut r0, &mut r2, &mut r4, &mut r1, k, base, 8, 4);
    s1(&mut r0, &mut r2, &mut r4, &mut r1, &mut r3); // crypto/serpent_generic.c:238
    store_and_load(&mut r3, &mut r4, &mut r1, &mut r0, k, base, 4, 0);
    s2(&mut r3, &mut r4, &mut r1, &mut r0, &mut r2); // crypto/serpent_generic.c:239
    store_and_load(&mut r2, &mut r4, &mut r3, &mut r0, k, base, 0, -4);
    s3(&mut r2, &mut r4, &mut r3, &mut r0, &mut r1); // crypto/serpent_generic.c:240
    store_and_load(&mut r0, &mut r1, &mut r4, &mut r2, k, base, -4, -8);
    s4(&mut r0, &mut r1, &mut r4, &mut r2, &mut r3); // crypto/serpent_generic.c:241
    store_and_load(&mut r1, &mut r4, &mut r2, &mut r3, k, base, -8, -12);
    s5(&mut r1, &mut r4, &mut r2, &mut r3, &mut r0); // crypto/serpent_generic.c:242
    store_and_load(&mut r0, &mut r1, &mut r4, &mut r3, k, base, -12, -16);
    s6(&mut r0, &mut r1, &mut r4, &mut r3, &mut r2); // crypto/serpent_generic.c:243
    store_and_load(&mut r4, &mut r2, &mut r1, &mut r3, k, base, -16, -20);
    s7(&mut r4, &mut r2, &mut r1, &mut r3, &mut r0); // crypto/serpent_generic.c:244
    store_and_load(&mut r0, &mut r1, &mut r3, &mut r4, k, base, -20, -24);
    s0(&mut r0, &mut r1, &mut r3, &mut r4, &mut r2); // crypto/serpent_generic.c:245
    store_and_load(&mut r3, &mut r1, &mut r4, &mut r0, k, base, -24, -28);
    base -= 50;
    // crypto/serpent_generic.c:246
    s1(&mut r3, &mut r1, &mut r4, &mut r0, &mut r2); // crypto/serpent_generic.c:247
    store_and_load(&mut r2, &mut r4, &mut r0, &mut r3, k, base, 22, 18);
    s2(&mut r2, &mut r4, &mut r0, &mut r3, &mut r1); // crypto/serpent_generic.c:248
    store_and_load(&mut r1, &mut r4, &mut r2, &mut r3, k, base, 18, 14);
    s3(&mut r1, &mut r4, &mut r2, &mut r3, &mut r0); // crypto/serpent_generic.c:249
    store_and_load(&mut r3, &mut r0, &mut r4, &mut r1, k, base, 14, 10);
    s4(&mut r3, &mut r0, &mut r4, &mut r1, &mut r2); // crypto/serpent_generic.c:250
    store_and_load(&mut r0, &mut r4, &mut r1, &mut r2, k, base, 10, 6);
    s5(&mut r0, &mut r4, &mut r1, &mut r2, &mut r3); // crypto/serpent_generic.c:251
    store_and_load(&mut r3, &mut r0, &mut r4, &mut r2, k, base, 6, 2);
    s6(&mut r3, &mut r0, &mut r4, &mut r2, &mut r1); // crypto/serpent_generic.c:252
    store_and_load(&mut r4, &mut r1, &mut r0, &mut r2, k, base, 2, -2);
    s7(&mut r4, &mut r1, &mut r0, &mut r2, &mut r3); // crypto/serpent_generic.c:253
    store_and_load(&mut r3, &mut r0, &mut r2, &mut r4, k, base, -2, -6);
    s0(&mut r3, &mut r0, &mut r2, &mut r4, &mut r1); // crypto/serpent_generic.c:254
    store_and_load(&mut r2, &mut r0, &mut r4, &mut r3, k, base, -6, -10);
    s1(&mut r2, &mut r0, &mut r4, &mut r3, &mut r1); // crypto/serpent_generic.c:255
    store_and_load(&mut r1, &mut r4, &mut r3, &mut r2, k, base, -10, -14);
    s2(&mut r1, &mut r4, &mut r3, &mut r2, &mut r0); // crypto/serpent_generic.c:256
    store_and_load(&mut r0, &mut r4, &mut r1, &mut r2, k, base, -14, -18);
    s3(&mut r0, &mut r4, &mut r1, &mut r2, &mut r3); // crypto/serpent_generic.c:257
    store_and_load(&mut r2, &mut r3, &mut r4, &mut r0, k, base, -18, -22);
    base -= 50;
    // crypto/serpent_generic.c:258
    s4(&mut r2, &mut r3, &mut r4, &mut r0, &mut r1); // crypto/serpent_generic.c:259
    store_and_load(&mut r3, &mut r4, &mut r0, &mut r1, k, base, 28, 24);
    s5(&mut r3, &mut r4, &mut r0, &mut r1, &mut r2); // crypto/serpent_generic.c:260
    store_and_load(&mut r2, &mut r3, &mut r4, &mut r1, k, base, 24, 20);
    s6(&mut r2, &mut r3, &mut r4, &mut r1, &mut r0); // crypto/serpent_generic.c:261
    store_and_load(&mut r4, &mut r0, &mut r3, &mut r1, k, base, 20, 16);
    s7(&mut r4, &mut r0, &mut r3, &mut r1, &mut r2); // crypto/serpent_generic.c:262
    store_and_load(&mut r2, &mut r3, &mut r1, &mut r4, k, base, 16, 12);
    s0(&mut r2, &mut r3, &mut r1, &mut r4, &mut r0); // crypto/serpent_generic.c:263
    store_and_load(&mut r1, &mut r3, &mut r4, &mut r2, k, base, 12, 8);
    s1(&mut r1, &mut r3, &mut r4, &mut r2, &mut r0); // crypto/serpent_generic.c:264
    store_and_load(&mut r0, &mut r4, &mut r2, &mut r1, k, base, 8, 4);
    s2(&mut r0, &mut r4, &mut r2, &mut r1, &mut r3); // crypto/serpent_generic.c:265
    store_and_load(&mut r3, &mut r4, &mut r0, &mut r1, k, base, 4, 0);
    s3(&mut r3, &mut r4, &mut r0, &mut r1, &mut r2); // crypto/serpent_generic.c:266
    store_keys(&mut r1, &mut r2, &mut r4, &mut r3, k, base, 0);
}

unsafe extern "C" fn serpent_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // __serpent_setkey (crypto/serpent_generic.c:269-449) plus the
    // serpent_setkey tfm wrapper (:452-455). Reject a key longer than the
    // 32-byte padded key (the crypto core gates key_len by
    // cia_min/max_keysize, crypto/cipher.c:48; the direct-call guard
    // keeps the copies below in bounds instead of panicking, RFC-006
    // section 3.3). SERPENT_MIN_KEY_SIZE is 0, so a zero-length key is
    // legal and only gets the 0x01 padding byte.
    if key_len > SERPENT_MAX_KEY_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    // SAFETY: in_key holds key_len readable bytes; the core gates key_len
    // by cia_min/max_keysize, so key_len fits the 32-byte padded key. A
    // zero-length key may arrive with a NULL pointer (the keyless
    // serpent_tv_template vector passes (NULL, 0) through
    // crypto_cipher_setkey), and core::slice::from_raw_parts forbids a
    // NULL pointer even for an empty slice, so the empty case takes the
    // empty slice instead.
    let in_key: &[u8] = if key_len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(in_key, key_len as usize) }
    };
    // Copy key, add padding (crypto/serpent_generic.c:278-285): key bytes
    // verbatim, one 0x01 byte, then zero fill to 32 bytes.
    let mut k8 = [0u8; SERPENT_MAX_KEY_SIZE];
    k8[..key_len as usize].copy_from_slice(in_key);
    if (key_len as usize) < SERPENT_MAX_KEY_SIZE {
        k8[key_len as usize] = 1;
    }
    // le32_to_cpu of the first eight words (crypto/serpent_generic.c:287-295).
    // SAFETY: tfm owns a ctx area of cra_ctxsize bytes, the struct
    // serpent_ctx layout (include/crypto/serpent.h:15-17). One mutable
    // binding for the whole ctx keeps the field writes in place.
    let ctx: &mut bindings::serpent_ctx =
        unsafe { &mut *bindings::crypto_tfm_ctx(tfm).cast::<bindings::serpent_ctx>() };
    let k = &mut ctx.expkey;
    for i in 0..8 {
        k[i] = u32::from_le_bytes(k8[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut r0 = k[3];
    let mut r1 = k[4];
    let mut r2 = k[5];
    let mut r3 = k[6];
    let mut r4 = k[7];
    keyiter(k[0], &mut r0, r4, r2, 0, &mut k[0]); // crypto/serpent_generic.c:305
    keyiter(k[1], &mut r1, r0, r3, 1, &mut k[1]); // crypto/serpent_generic.c:306
    keyiter(k[2], &mut r2, r1, r4, 2, &mut k[2]); // crypto/serpent_generic.c:307
    keyiter(k[3], &mut r3, r2, r0, 3, &mut k[3]); // crypto/serpent_generic.c:308
    keyiter(k[4], &mut r4, r3, r1, 4, &mut k[4]); // crypto/serpent_generic.c:309
    keyiter(k[5], &mut r0, r4, r2, 5, &mut k[5]); // crypto/serpent_generic.c:310
    keyiter(k[6], &mut r1, r0, r3, 6, &mut k[6]); // crypto/serpent_generic.c:311
    keyiter(k[7], &mut r2, r1, r4, 7, &mut k[7]); // crypto/serpent_generic.c:312
    keyiter(k[0], &mut r3, r2, r0, 8, &mut k[8]); // crypto/serpent_generic.c:314
    keyiter(k[1], &mut r4, r3, r1, 9, &mut k[9]); // crypto/serpent_generic.c:315
    keyiter(k[2], &mut r0, r4, r2, 10, &mut k[10]); // crypto/serpent_generic.c:316
    keyiter(k[3], &mut r1, r0, r3, 11, &mut k[11]); // crypto/serpent_generic.c:317
    keyiter(k[4], &mut r2, r1, r4, 12, &mut k[12]); // crypto/serpent_generic.c:318
    keyiter(k[5], &mut r3, r2, r0, 13, &mut k[13]); // crypto/serpent_generic.c:319
    keyiter(k[6], &mut r4, r3, r1, 14, &mut k[14]); // crypto/serpent_generic.c:320
    keyiter(k[7], &mut r0, r4, r2, 15, &mut k[15]); // crypto/serpent_generic.c:321
    keyiter(k[8], &mut r1, r0, r3, 16, &mut k[16]); // crypto/serpent_generic.c:322
    keyiter(k[9], &mut r2, r1, r4, 17, &mut k[17]); // crypto/serpent_generic.c:323
    keyiter(k[10], &mut r3, r2, r0, 18, &mut k[18]); // crypto/serpent_generic.c:324
    keyiter(k[11], &mut r4, r3, r1, 19, &mut k[19]); // crypto/serpent_generic.c:325
    keyiter(k[12], &mut r0, r4, r2, 20, &mut k[20]); // crypto/serpent_generic.c:326
    keyiter(k[13], &mut r1, r0, r3, 21, &mut k[21]); // crypto/serpent_generic.c:327
    keyiter(k[14], &mut r2, r1, r4, 22, &mut k[22]); // crypto/serpent_generic.c:328
    keyiter(k[15], &mut r3, r2, r0, 23, &mut k[23]); // crypto/serpent_generic.c:329
    keyiter(k[16], &mut r4, r3, r1, 24, &mut k[24]); // crypto/serpent_generic.c:330
    keyiter(k[17], &mut r0, r4, r2, 25, &mut k[25]); // crypto/serpent_generic.c:331
    keyiter(k[18], &mut r1, r0, r3, 26, &mut k[26]); // crypto/serpent_generic.c:332
    keyiter(k[19], &mut r2, r1, r4, 27, &mut k[27]); // crypto/serpent_generic.c:333
    keyiter(k[20], &mut r3, r2, r0, 28, &mut k[28]); // crypto/serpent_generic.c:334
    keyiter(k[21], &mut r4, r3, r1, 29, &mut k[29]); // crypto/serpent_generic.c:335
    keyiter(k[22], &mut r0, r4, r2, 30, &mut k[30]); // crypto/serpent_generic.c:336
    keyiter(k[23], &mut r1, r0, r3, 31, &mut k[31]); // crypto/serpent_generic.c:337
                                                     // crypto/serpent_generic.c:339 (k += 50)
    keyiter(k[24], &mut r2, r1, r4, 32, &mut k[32]); // crypto/serpent_generic.c:341
    keyiter(k[25], &mut r3, r2, r0, 33, &mut k[33]); // crypto/serpent_generic.c:342
    keyiter(k[26], &mut r4, r3, r1, 34, &mut k[34]); // crypto/serpent_generic.c:343
    keyiter(k[27], &mut r0, r4, r2, 35, &mut k[35]); // crypto/serpent_generic.c:344
    keyiter(k[28], &mut r1, r0, r3, 36, &mut k[36]); // crypto/serpent_generic.c:345
    keyiter(k[29], &mut r2, r1, r4, 37, &mut k[37]); // crypto/serpent_generic.c:346
    keyiter(k[30], &mut r3, r2, r0, 38, &mut k[38]); // crypto/serpent_generic.c:347
    keyiter(k[31], &mut r4, r3, r1, 39, &mut k[39]); // crypto/serpent_generic.c:348
    keyiter(k[32], &mut r0, r4, r2, 40, &mut k[40]); // crypto/serpent_generic.c:349
    keyiter(k[33], &mut r1, r0, r3, 41, &mut k[41]); // crypto/serpent_generic.c:350
    keyiter(k[34], &mut r2, r1, r4, 42, &mut k[42]); // crypto/serpent_generic.c:351
    keyiter(k[35], &mut r3, r2, r0, 43, &mut k[43]); // crypto/serpent_generic.c:352
    keyiter(k[36], &mut r4, r3, r1, 44, &mut k[44]); // crypto/serpent_generic.c:353
    keyiter(k[37], &mut r0, r4, r2, 45, &mut k[45]); // crypto/serpent_generic.c:354
    keyiter(k[38], &mut r1, r0, r3, 46, &mut k[46]); // crypto/serpent_generic.c:355
    keyiter(k[39], &mut r2, r1, r4, 47, &mut k[47]); // crypto/serpent_generic.c:356
    keyiter(k[40], &mut r3, r2, r0, 48, &mut k[48]); // crypto/serpent_generic.c:357
    keyiter(k[41], &mut r4, r3, r1, 49, &mut k[49]); // crypto/serpent_generic.c:358
    keyiter(k[42], &mut r0, r4, r2, 50, &mut k[50]); // crypto/serpent_generic.c:359
    keyiter(k[43], &mut r1, r0, r3, 51, &mut k[51]); // crypto/serpent_generic.c:360
    keyiter(k[44], &mut r2, r1, r4, 52, &mut k[52]); // crypto/serpent_generic.c:361
    keyiter(k[45], &mut r3, r2, r0, 53, &mut k[53]); // crypto/serpent_generic.c:362
    keyiter(k[46], &mut r4, r3, r1, 54, &mut k[54]); // crypto/serpent_generic.c:363
    keyiter(k[47], &mut r0, r4, r2, 55, &mut k[55]); // crypto/serpent_generic.c:364
    keyiter(k[48], &mut r1, r0, r3, 56, &mut k[56]); // crypto/serpent_generic.c:365
    keyiter(k[49], &mut r2, r1, r4, 57, &mut k[57]); // crypto/serpent_generic.c:366
    keyiter(k[50], &mut r3, r2, r0, 58, &mut k[58]); // crypto/serpent_generic.c:367
    keyiter(k[51], &mut r4, r3, r1, 59, &mut k[59]); // crypto/serpent_generic.c:368
    keyiter(k[52], &mut r0, r4, r2, 60, &mut k[60]); // crypto/serpent_generic.c:369
    keyiter(k[53], &mut r1, r0, r3, 61, &mut k[61]); // crypto/serpent_generic.c:370
    keyiter(k[54], &mut r2, r1, r4, 62, &mut k[62]); // crypto/serpent_generic.c:371
    keyiter(k[55], &mut r3, r2, r0, 63, &mut k[63]); // crypto/serpent_generic.c:372
    keyiter(k[56], &mut r4, r3, r1, 64, &mut k[64]); // crypto/serpent_generic.c:373
    keyiter(k[57], &mut r0, r4, r2, 65, &mut k[65]); // crypto/serpent_generic.c:374
    keyiter(k[58], &mut r1, r0, r3, 66, &mut k[66]); // crypto/serpent_generic.c:375
    keyiter(k[59], &mut r2, r1, r4, 67, &mut k[67]); // crypto/serpent_generic.c:376
    keyiter(k[60], &mut r3, r2, r0, 68, &mut k[68]); // crypto/serpent_generic.c:377
    keyiter(k[61], &mut r4, r3, r1, 69, &mut k[69]); // crypto/serpent_generic.c:378
    keyiter(k[62], &mut r0, r4, r2, 70, &mut k[70]); // crypto/serpent_generic.c:379
    keyiter(k[63], &mut r1, r0, r3, 71, &mut k[71]); // crypto/serpent_generic.c:380
    keyiter(k[64], &mut r2, r1, r4, 72, &mut k[72]); // crypto/serpent_generic.c:381
    keyiter(k[65], &mut r3, r2, r0, 73, &mut k[73]); // crypto/serpent_generic.c:382
    keyiter(k[66], &mut r4, r3, r1, 74, &mut k[74]); // crypto/serpent_generic.c:383
    keyiter(k[67], &mut r0, r4, r2, 75, &mut k[75]); // crypto/serpent_generic.c:384
    keyiter(k[68], &mut r1, r0, r3, 76, &mut k[76]); // crypto/serpent_generic.c:385
    keyiter(k[69], &mut r2, r1, r4, 77, &mut k[77]); // crypto/serpent_generic.c:386
    keyiter(k[70], &mut r3, r2, r0, 78, &mut k[78]); // crypto/serpent_generic.c:387
    keyiter(k[71], &mut r4, r3, r1, 79, &mut k[79]); // crypto/serpent_generic.c:388
    keyiter(k[72], &mut r0, r4, r2, 80, &mut k[80]); // crypto/serpent_generic.c:389
    keyiter(k[73], &mut r1, r0, r3, 81, &mut k[81]); // crypto/serpent_generic.c:390
                                                     // crypto/serpent_generic.c:392 (k += 50)
    keyiter(k[74], &mut r2, r1, r4, 82, &mut k[82]); // crypto/serpent_generic.c:394
    keyiter(k[75], &mut r3, r2, r0, 83, &mut k[83]); // crypto/serpent_generic.c:395
    keyiter(k[76], &mut r4, r3, r1, 84, &mut k[84]); // crypto/serpent_generic.c:396
    keyiter(k[77], &mut r0, r4, r2, 85, &mut k[85]); // crypto/serpent_generic.c:397
    keyiter(k[78], &mut r1, r0, r3, 86, &mut k[86]); // crypto/serpent_generic.c:398
    keyiter(k[79], &mut r2, r1, r4, 87, &mut k[87]); // crypto/serpent_generic.c:399
    keyiter(k[80], &mut r3, r2, r0, 88, &mut k[88]); // crypto/serpent_generic.c:400
    keyiter(k[81], &mut r4, r3, r1, 89, &mut k[89]); // crypto/serpent_generic.c:401
    keyiter(k[82], &mut r0, r4, r2, 90, &mut k[90]); // crypto/serpent_generic.c:402
    keyiter(k[83], &mut r1, r0, r3, 91, &mut k[91]); // crypto/serpent_generic.c:403
    keyiter(k[84], &mut r2, r1, r4, 92, &mut k[92]); // crypto/serpent_generic.c:404
    keyiter(k[85], &mut r3, r2, r0, 93, &mut k[93]); // crypto/serpent_generic.c:405
    keyiter(k[86], &mut r4, r3, r1, 94, &mut k[94]); // crypto/serpent_generic.c:406
    keyiter(k[87], &mut r0, r4, r2, 95, &mut k[95]); // crypto/serpent_generic.c:407
    keyiter(k[88], &mut r1, r0, r3, 96, &mut k[96]); // crypto/serpent_generic.c:408
    keyiter(k[89], &mut r2, r1, r4, 97, &mut k[97]); // crypto/serpent_generic.c:409
    keyiter(k[90], &mut r3, r2, r0, 98, &mut k[98]); // crypto/serpent_generic.c:410
    keyiter(k[91], &mut r4, r3, r1, 99, &mut k[99]); // crypto/serpent_generic.c:411
    keyiter(k[92], &mut r0, r4, r2, 100, &mut k[100]); // crypto/serpent_generic.c:412
    keyiter(k[93], &mut r1, r0, r3, 101, &mut k[101]); // crypto/serpent_generic.c:413
    keyiter(k[94], &mut r2, r1, r4, 102, &mut k[102]); // crypto/serpent_generic.c:414
    keyiter(k[95], &mut r3, r2, r0, 103, &mut k[103]); // crypto/serpent_generic.c:415
    keyiter(k[96], &mut r4, r3, r1, 104, &mut k[104]); // crypto/serpent_generic.c:416
    keyiter(k[97], &mut r0, r4, r2, 105, &mut k[105]); // crypto/serpent_generic.c:417
    keyiter(k[98], &mut r1, r0, r3, 106, &mut k[106]); // crypto/serpent_generic.c:418
    keyiter(k[99], &mut r2, r1, r4, 107, &mut k[107]); // crypto/serpent_generic.c:419
    keyiter(k[100], &mut r3, r2, r0, 108, &mut k[108]); // crypto/serpent_generic.c:420
    keyiter(k[101], &mut r4, r3, r1, 109, &mut k[109]); // crypto/serpent_generic.c:421
    keyiter(k[102], &mut r0, r4, r2, 110, &mut k[110]); // crypto/serpent_generic.c:422
    keyiter(k[103], &mut r1, r0, r3, 111, &mut k[111]); // crypto/serpent_generic.c:423
    keyiter(k[104], &mut r2, r1, r4, 112, &mut k[112]); // crypto/serpent_generic.c:424
    keyiter(k[105], &mut r3, r2, r0, 113, &mut k[113]); // crypto/serpent_generic.c:425
    keyiter(k[106], &mut r4, r3, r1, 114, &mut k[114]); // crypto/serpent_generic.c:426
    keyiter(k[107], &mut r0, r4, r2, 115, &mut k[115]); // crypto/serpent_generic.c:427
    keyiter(k[108], &mut r1, r0, r3, 116, &mut k[116]); // crypto/serpent_generic.c:428
    keyiter(k[109], &mut r2, r1, r4, 117, &mut k[117]); // crypto/serpent_generic.c:429
    keyiter(k[110], &mut r3, r2, r0, 118, &mut k[118]); // crypto/serpent_generic.c:430
    keyiter(k[111], &mut r4, r3, r1, 119, &mut k[119]); // crypto/serpent_generic.c:431
    keyiter(k[112], &mut r0, r4, r2, 120, &mut k[120]); // crypto/serpent_generic.c:432
    keyiter(k[113], &mut r1, r0, r3, 121, &mut k[121]); // crypto/serpent_generic.c:433
    keyiter(k[114], &mut r2, r1, r4, 122, &mut k[122]); // crypto/serpent_generic.c:434
    keyiter(k[115], &mut r3, r2, r0, 123, &mut k[123]); // crypto/serpent_generic.c:435
    keyiter(k[116], &mut r4, r3, r1, 124, &mut k[124]); // crypto/serpent_generic.c:436
    keyiter(k[117], &mut r0, r4, r2, 125, &mut k[125]); // crypto/serpent_generic.c:437
    keyiter(k[118], &mut r1, r0, r3, 126, &mut k[126]); // crypto/serpent_generic.c:438
    keyiter(k[119], &mut r2, r1, r4, 127, &mut k[127]); // crypto/serpent_generic.c:439
    keyiter(k[120], &mut r3, r2, r0, 128, &mut k[128]); // crypto/serpent_generic.c:440
    keyiter(k[121], &mut r4, r3, r1, 129, &mut k[129]); // crypto/serpent_generic.c:441
    keyiter(k[122], &mut r0, r4, r2, 130, &mut k[130]); // crypto/serpent_generic.c:442
    keyiter(k[123], &mut r1, r0, r3, 131, &mut k[131]); // crypto/serpent_generic.c:443

    // Apply S-boxes (crypto/serpent_generic.c:445-446).
    serpent_setkey_sbox(r0, r1, r2, r3, r4, k);

    0
}

// get_unaligned_le32 / put_unaligned_le32 block IO, the serpent cipher
// is little-endian on the wire.
fn read_block_le(inbuf: *const u8) -> [u32; 4] {
    // SAFETY: the caller holds SERPENT_BLOCK_SIZE readable bytes at inbuf.
    let inbuf = unsafe { core::slice::from_raw_parts(inbuf, SERPENT_BLOCK_SIZE) };
    let mut block = [0u32; 4];
    for (i, b) in block.iter_mut().enumerate() {
        *b = u32::from_le_bytes(inbuf[4 * i..4 * i + 4].try_into().unwrap());
    }
    block
}

fn write_block_le(outbuf: *mut u8, b0: u32, b1: u32, b2: u32, b3: u32) {
    // SAFETY: the caller holds SERPENT_BLOCK_SIZE writable bytes at outbuf.
    let outbuf = unsafe { core::slice::from_raw_parts_mut(outbuf, SERPENT_BLOCK_SIZE) };
    outbuf[0..4].copy_from_slice(&b0.to_le_bytes());
    outbuf[4..8].copy_from_slice(&b1.to_le_bytes());
    outbuf[8..12].copy_from_slice(&b2.to_le_bytes());
    outbuf[12..16].copy_from_slice(&b3.to_le_bytes());
}

unsafe extern "C" fn serpent_encrypt(
    tfm: *mut bindings::crypto_tfm,
    outbuf: *mut u8,
    inbuf: *const u8,
) {
    // serpent_encrypt (crypto/serpent_generic.c:510-515) calling
    // __serpent_encrypt (:458-507).
    // SAFETY: tfm ctx was written by serpent_setkey; the read-only use here
    // matches the C.
    let c: &bindings::serpent_ctx =
        unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::serpent_ctx>() };
    let kk = &c.expkey;
    let blk = read_block_le(inbuf);
    let mut r0 = blk[0];
    let mut r1 = blk[1];
    let mut r2 = blk[2];
    let mut r3 = blk[3];
    // r4 is written by the first S-box before any read.
    let mut r4 = 0u32;
    k_xor(&mut r0, &mut r1, &mut r2, &mut r3, kk, 0); // crypto/serpent_generic.c:469
    s0(&mut r0, &mut r1, &mut r2, &mut r3, &mut r4); // crypto/serpent_generic.c:470
    lk(&mut r2, &mut r1, &mut r3, &mut r0, &mut r4, kk, 1);
    s1(&mut r2, &mut r1, &mut r3, &mut r0, &mut r4); // crypto/serpent_generic.c:471
    lk(&mut r4, &mut r3, &mut r0, &mut r2, &mut r1, kk, 2);
    s2(&mut r4, &mut r3, &mut r0, &mut r2, &mut r1); // crypto/serpent_generic.c:472
    lk(&mut r1, &mut r3, &mut r4, &mut r2, &mut r0, kk, 3);
    s3(&mut r1, &mut r3, &mut r4, &mut r2, &mut r0); // crypto/serpent_generic.c:473
    lk(&mut r2, &mut r0, &mut r3, &mut r1, &mut r4, kk, 4);
    s4(&mut r2, &mut r0, &mut r3, &mut r1, &mut r4); // crypto/serpent_generic.c:474
    lk(&mut r0, &mut r3, &mut r1, &mut r4, &mut r2, kk, 5);
    s5(&mut r0, &mut r3, &mut r1, &mut r4, &mut r2); // crypto/serpent_generic.c:475
    lk(&mut r2, &mut r0, &mut r3, &mut r4, &mut r1, kk, 6);
    s6(&mut r2, &mut r0, &mut r3, &mut r4, &mut r1); // crypto/serpent_generic.c:476
    lk(&mut r3, &mut r1, &mut r0, &mut r4, &mut r2, kk, 7);
    s7(&mut r3, &mut r1, &mut r0, &mut r4, &mut r2); // crypto/serpent_generic.c:477
    lk(&mut r2, &mut r0, &mut r4, &mut r3, &mut r1, kk, 8);
    s0(&mut r2, &mut r0, &mut r4, &mut r3, &mut r1); // crypto/serpent_generic.c:478
    lk(&mut r4, &mut r0, &mut r3, &mut r2, &mut r1, kk, 9);
    s1(&mut r4, &mut r0, &mut r3, &mut r2, &mut r1); // crypto/serpent_generic.c:479
    lk(&mut r1, &mut r3, &mut r2, &mut r4, &mut r0, kk, 10);
    s2(&mut r1, &mut r3, &mut r2, &mut r4, &mut r0); // crypto/serpent_generic.c:480
    lk(&mut r0, &mut r3, &mut r1, &mut r4, &mut r2, kk, 11);
    s3(&mut r0, &mut r3, &mut r1, &mut r4, &mut r2); // crypto/serpent_generic.c:481
    lk(&mut r4, &mut r2, &mut r3, &mut r0, &mut r1, kk, 12);
    s4(&mut r4, &mut r2, &mut r3, &mut r0, &mut r1); // crypto/serpent_generic.c:482
    lk(&mut r2, &mut r3, &mut r0, &mut r1, &mut r4, kk, 13);
    s5(&mut r2, &mut r3, &mut r0, &mut r1, &mut r4); // crypto/serpent_generic.c:483
    lk(&mut r4, &mut r2, &mut r3, &mut r1, &mut r0, kk, 14);
    s6(&mut r4, &mut r2, &mut r3, &mut r1, &mut r0); // crypto/serpent_generic.c:484
    lk(&mut r3, &mut r0, &mut r2, &mut r1, &mut r4, kk, 15);
    s7(&mut r3, &mut r0, &mut r2, &mut r1, &mut r4); // crypto/serpent_generic.c:485
    lk(&mut r4, &mut r2, &mut r1, &mut r3, &mut r0, kk, 16);
    s0(&mut r4, &mut r2, &mut r1, &mut r3, &mut r0); // crypto/serpent_generic.c:486
    lk(&mut r1, &mut r2, &mut r3, &mut r4, &mut r0, kk, 17);
    s1(&mut r1, &mut r2, &mut r3, &mut r4, &mut r0); // crypto/serpent_generic.c:487
    lk(&mut r0, &mut r3, &mut r4, &mut r1, &mut r2, kk, 18);
    s2(&mut r0, &mut r3, &mut r4, &mut r1, &mut r2); // crypto/serpent_generic.c:488
    lk(&mut r2, &mut r3, &mut r0, &mut r1, &mut r4, kk, 19);
    s3(&mut r2, &mut r3, &mut r0, &mut r1, &mut r4); // crypto/serpent_generic.c:489
    lk(&mut r1, &mut r4, &mut r3, &mut r2, &mut r0, kk, 20);
    s4(&mut r1, &mut r4, &mut r3, &mut r2, &mut r0); // crypto/serpent_generic.c:490
    lk(&mut r4, &mut r3, &mut r2, &mut r0, &mut r1, kk, 21);
    s5(&mut r4, &mut r3, &mut r2, &mut r0, &mut r1); // crypto/serpent_generic.c:491
    lk(&mut r1, &mut r4, &mut r3, &mut r0, &mut r2, kk, 22);
    s6(&mut r1, &mut r4, &mut r3, &mut r0, &mut r2); // crypto/serpent_generic.c:492
    lk(&mut r3, &mut r2, &mut r4, &mut r0, &mut r1, kk, 23);
    s7(&mut r3, &mut r2, &mut r4, &mut r0, &mut r1); // crypto/serpent_generic.c:493
    lk(&mut r1, &mut r4, &mut r0, &mut r3, &mut r2, kk, 24);
    s0(&mut r1, &mut r4, &mut r0, &mut r3, &mut r2); // crypto/serpent_generic.c:494
    lk(&mut r0, &mut r4, &mut r3, &mut r1, &mut r2, kk, 25);
    s1(&mut r0, &mut r4, &mut r3, &mut r1, &mut r2); // crypto/serpent_generic.c:495
    lk(&mut r2, &mut r3, &mut r1, &mut r0, &mut r4, kk, 26);
    s2(&mut r2, &mut r3, &mut r1, &mut r0, &mut r4); // crypto/serpent_generic.c:496
    lk(&mut r4, &mut r3, &mut r2, &mut r0, &mut r1, kk, 27);
    s3(&mut r4, &mut r3, &mut r2, &mut r0, &mut r1); // crypto/serpent_generic.c:497
    lk(&mut r0, &mut r1, &mut r3, &mut r4, &mut r2, kk, 28);
    s4(&mut r0, &mut r1, &mut r3, &mut r4, &mut r2); // crypto/serpent_generic.c:498
    lk(&mut r1, &mut r3, &mut r4, &mut r2, &mut r0, kk, 29);
    s5(&mut r1, &mut r3, &mut r4, &mut r2, &mut r0); // crypto/serpent_generic.c:499
    lk(&mut r0, &mut r1, &mut r3, &mut r2, &mut r4, kk, 30);
    s6(&mut r0, &mut r1, &mut r3, &mut r2, &mut r4); // crypto/serpent_generic.c:500
    lk(&mut r3, &mut r4, &mut r1, &mut r2, &mut r0, kk, 31);
    s7(&mut r3, &mut r4, &mut r1, &mut r2, &mut r0); // crypto/serpent_generic.c:501
    k_xor(&mut r0, &mut r1, &mut r2, &mut r3, kk, 32);

    write_block_le(outbuf, r0, r1, r2, r3);
}

unsafe extern "C" fn serpent_decrypt(
    tfm: *mut bindings::crypto_tfm,
    outbuf: *mut u8,
    inbuf: *const u8,
) {
    // serpent_decrypt (crypto/serpent_generic.c:569-574) calling
    // __serpent_decrypt (:517-566).
    // SAFETY: tfm ctx was written by serpent_setkey; the read-only use here
    // matches the C.
    let c: &bindings::serpent_ctx =
        unsafe { &*bindings::crypto_tfm_ctx(tfm).cast::<bindings::serpent_ctx>() };
    let kk = &c.expkey;
    let blk = read_block_le(inbuf);
    let mut r0 = blk[0];
    let mut r1 = blk[1];
    let mut r2 = blk[2];
    let mut r3 = blk[3];
    // r4 is written by the first inverse S-box before any read.
    let mut r4 = 0u32;
    k_xor(&mut r0, &mut r1, &mut r2, &mut r3, kk, 32); // crypto/serpent_generic.c:528
    si7(&mut r0, &mut r1, &mut r2, &mut r3, &mut r4); // crypto/serpent_generic.c:529
    kl(&mut r1, &mut r3, &mut r0, &mut r4, &mut r2, kk, 31);
    si6(&mut r1, &mut r3, &mut r0, &mut r4, &mut r2); // crypto/serpent_generic.c:530
    kl(&mut r0, &mut r2, &mut r4, &mut r1, &mut r3, kk, 30);
    si5(&mut r0, &mut r2, &mut r4, &mut r1, &mut r3); // crypto/serpent_generic.c:531
    kl(&mut r2, &mut r3, &mut r0, &mut r4, &mut r1, kk, 29);
    si4(&mut r2, &mut r3, &mut r0, &mut r4, &mut r1); // crypto/serpent_generic.c:532
    kl(&mut r2, &mut r0, &mut r1, &mut r4, &mut r3, kk, 28);
    si3(&mut r2, &mut r0, &mut r1, &mut r4, &mut r3); // crypto/serpent_generic.c:533
    kl(&mut r1, &mut r2, &mut r3, &mut r4, &mut r0, kk, 27);
    si2(&mut r1, &mut r2, &mut r3, &mut r4, &mut r0); // crypto/serpent_generic.c:534
    kl(&mut r2, &mut r0, &mut r4, &mut r3, &mut r1, kk, 26);
    si1(&mut r2, &mut r0, &mut r4, &mut r3, &mut r1); // crypto/serpent_generic.c:535
    kl(&mut r1, &mut r0, &mut r4, &mut r3, &mut r2, kk, 25);
    si0(&mut r1, &mut r0, &mut r4, &mut r3, &mut r2); // crypto/serpent_generic.c:536
    kl(&mut r4, &mut r2, &mut r0, &mut r1, &mut r3, kk, 24);
    si7(&mut r4, &mut r2, &mut r0, &mut r1, &mut r3); // crypto/serpent_generic.c:537
    kl(&mut r2, &mut r1, &mut r4, &mut r3, &mut r0, kk, 23);
    si6(&mut r2, &mut r1, &mut r4, &mut r3, &mut r0); // crypto/serpent_generic.c:538
    kl(&mut r4, &mut r0, &mut r3, &mut r2, &mut r1, kk, 22);
    si5(&mut r4, &mut r0, &mut r3, &mut r2, &mut r1); // crypto/serpent_generic.c:539
    kl(&mut r0, &mut r1, &mut r4, &mut r3, &mut r2, kk, 21);
    si4(&mut r0, &mut r1, &mut r4, &mut r3, &mut r2); // crypto/serpent_generic.c:540
    kl(&mut r0, &mut r4, &mut r2, &mut r3, &mut r1, kk, 20);
    si3(&mut r0, &mut r4, &mut r2, &mut r3, &mut r1); // crypto/serpent_generic.c:541
    kl(&mut r2, &mut r0, &mut r1, &mut r3, &mut r4, kk, 19);
    si2(&mut r2, &mut r0, &mut r1, &mut r3, &mut r4); // crypto/serpent_generic.c:542
    kl(&mut r0, &mut r4, &mut r3, &mut r1, &mut r2, kk, 18);
    si1(&mut r0, &mut r4, &mut r3, &mut r1, &mut r2); // crypto/serpent_generic.c:543
    kl(&mut r2, &mut r4, &mut r3, &mut r1, &mut r0, kk, 17);
    si0(&mut r2, &mut r4, &mut r3, &mut r1, &mut r0); // crypto/serpent_generic.c:544
    kl(&mut r3, &mut r0, &mut r4, &mut r2, &mut r1, kk, 16);
    si7(&mut r3, &mut r0, &mut r4, &mut r2, &mut r1); // crypto/serpent_generic.c:545
    kl(&mut r0, &mut r2, &mut r3, &mut r1, &mut r4, kk, 15);
    si6(&mut r0, &mut r2, &mut r3, &mut r1, &mut r4); // crypto/serpent_generic.c:546
    kl(&mut r3, &mut r4, &mut r1, &mut r0, &mut r2, kk, 14);
    si5(&mut r3, &mut r4, &mut r1, &mut r0, &mut r2); // crypto/serpent_generic.c:547
    kl(&mut r4, &mut r2, &mut r3, &mut r1, &mut r0, kk, 13);
    si4(&mut r4, &mut r2, &mut r3, &mut r1, &mut r0); // crypto/serpent_generic.c:548
    kl(&mut r4, &mut r3, &mut r0, &mut r1, &mut r2, kk, 12);
    si3(&mut r4, &mut r3, &mut r0, &mut r1, &mut r2); // crypto/serpent_generic.c:549
    kl(&mut r0, &mut r4, &mut r2, &mut r1, &mut r3, kk, 11);
    si2(&mut r0, &mut r4, &mut r2, &mut r1, &mut r3); // crypto/serpent_generic.c:550
    kl(&mut r4, &mut r3, &mut r1, &mut r2, &mut r0, kk, 10);
    si1(&mut r4, &mut r3, &mut r1, &mut r2, &mut r0); // crypto/serpent_generic.c:551
    kl(&mut r0, &mut r3, &mut r1, &mut r2, &mut r4, kk, 9);
    si0(&mut r0, &mut r3, &mut r1, &mut r2, &mut r4); // crypto/serpent_generic.c:552
    kl(&mut r1, &mut r4, &mut r3, &mut r0, &mut r2, kk, 8);
    si7(&mut r1, &mut r4, &mut r3, &mut r0, &mut r2); // crypto/serpent_generic.c:553
    kl(&mut r4, &mut r0, &mut r1, &mut r2, &mut r3, kk, 7);
    si6(&mut r4, &mut r0, &mut r1, &mut r2, &mut r3); // crypto/serpent_generic.c:554
    kl(&mut r1, &mut r3, &mut r2, &mut r4, &mut r0, kk, 6);
    si5(&mut r1, &mut r3, &mut r2, &mut r4, &mut r0); // crypto/serpent_generic.c:555
    kl(&mut r3, &mut r0, &mut r1, &mut r2, &mut r4, kk, 5);
    si4(&mut r3, &mut r0, &mut r1, &mut r2, &mut r4); // crypto/serpent_generic.c:556
    kl(&mut r3, &mut r1, &mut r4, &mut r2, &mut r0, kk, 4);
    si3(&mut r3, &mut r1, &mut r4, &mut r2, &mut r0); // crypto/serpent_generic.c:557
    kl(&mut r4, &mut r3, &mut r0, &mut r2, &mut r1, kk, 3);
    si2(&mut r4, &mut r3, &mut r0, &mut r2, &mut r1); // crypto/serpent_generic.c:558
    kl(&mut r3, &mut r1, &mut r2, &mut r0, &mut r4, kk, 2);
    si1(&mut r3, &mut r1, &mut r2, &mut r0, &mut r4); // crypto/serpent_generic.c:559
    kl(&mut r4, &mut r1, &mut r2, &mut r0, &mut r3, kk, 1);
    si0(&mut r4, &mut r1, &mut r2, &mut r0, &mut r3); // crypto/serpent_generic.c:560
    k_xor(&mut r2, &mut r3, &mut r1, &mut r4, kk, 0);

    // __serpent_decrypt writes r2, r3, r1, r4 in that order
    // (crypto/serpent_generic.c:562-565).
    write_block_le(outbuf, r2, r3, r1, r4);
}

module! {
    type: SerpentCipher,
    name: "serpent_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "Serpent Cipher Algorithm (Rust)",
    license: "GPL",
    alias: ["serpent", "crypto-serpent", "serpent-generic", "crypto-serpent-generic"],
}

struct SerpentCipher(KBox<bindings::crypto_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for SerpentCipher {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for SerpentCipher {}

impl kernel::Module for SerpentCipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid crypto_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        unsafe {
            // alg fields (crypto/serpent_generic.c:576-590); the rest keeps
            // the zero value, matching the C initializer.
            (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
            (*alg).cra_blocksize = SERPENT_BLOCK_SIZE as c_uint;
            (*alg).cra_ctxsize = size_of::<bindings::serpent_ctx>() as c_uint;
            (*alg).cra_priority = 100;
            // module.as_ptr() is NULL when builtin; the crypto core tolerates
            // NULL (crypto_check_module_sig, crypto/algapi.c:25-30), and a
            // builtin module cannot unload.
            (*alg).cra_module = module.as_ptr();
            let cipher = &mut (*alg).cra_u.cipher;
            cipher.cia_min_keysize = SERPENT_MIN_KEY_SIZE as c_uint;
            cipher.cia_max_keysize = SERPENT_MAX_KEY_SIZE as c_uint;
            cipher.cia_setkey = Some(serpent_setkey);
            cipher.cia_encrypt = Some(serpent_encrypt);
            cipher.cia_decrypt = Some(serpent_decrypt);
            bindings::shash_set_name(&mut *alg, c"serpent".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut *alg, c"serpent-generic".as_ptr().cast());
        }
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_alg(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for SerpentCipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_alg(&mut *self.0) };
    }
}

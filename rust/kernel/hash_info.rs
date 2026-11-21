// SPDX-License-Identifier: GPL-2.0

//! Hash algorithm name and digest size lookup tables.
//!
//! Counterpart of the C tables `hash_algo_name[]` and `hash_digest_size[]`
//! from `lib/crypto/hash_info.c`, declared in `include/crypto/hash_info.h`.
//! Both are indexed by `enum hash_algo` from
//! `include/uapi/linux/hash_info.h`. The 20 in-tree `.c` consumers (IMA,
//! EVM, IPE, ubifs, pkcs7, TPM and friends, see below) plus one trace
//! event header only read the tables, and none of them is gated on
//! `CONFIG_RUST`.
//!
//! # Why the C file keeps the tables as fallback
//!
//! Both tables are `EXPORT_SYMBOL_GPL` (`lib/crypto/hash_info.c`), which is
//! the same license Rust's automatic export publishes them under
//! (`EXPORT_SYMBOL_RUST_GPL` expands to `EXPORT_SYMBOL_GPL`), so Rust could
//! carry the exports on its own. What Rust cannot carry is the
//! `CONFIG_RUST=n` build: the consumers are not gated on `CONFIG_RUST`, so a
//! kernel without Rust support still needs the C tables. With
//! `CONFIG_RUST=y` `lib/crypto/Makefile` drops `hash_info.o` from the build
//! and the symbols come from this module; with `CONFIG_RUST=n` the original
//! tables stay under `#ifndef CONFIG_RUST` in `lib/crypto/hash_info.c`.
//!
//! This is the table-file two-state shape of `lib/bitrev.c` (commit
//! bd9d887876a1), not the function-forwarding `_rs` shape of
//! `lib/crypto/utils.c`: C cannot alias or forward an exported array, so
//! the symbol names stay identical in both states and no transitional
//! `_rs` name is added (M7 presence in both states).
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer is gated on
//! `CONFIG_RUST` or migrated, so that nothing references the tables in the
//! `CONFIG_RUST=n` configuration. Each criterion is rerunnable on the tree:
//!
//! 1. No call sites left: `git grep -nwF -e hash_algo_name
//!    -e hash_digest_size -- '*.c' '*.h'` must show only
//!    `include/crypto/hash_info.h`, `lib/crypto/hash_info.c`,
//!    `rust/kernel/hash_info.rs` and pure comment or doc mentions.
//!    Current: 20 `.c` files (crypto/asymmetric_keys/pkcs7_verify.c,
//!    drivers/char/tpm/tpm1-cmd.c, drivers/char/tpm/tpm2-cmd.c,
//!    drivers/virt/coco/guest/tsm-mr.c, fs/ubifs/auth.c, fs/ubifs/sb.c,
//!    fs/verity/hash_algs.c, security/integrity/digsig_asymmetric.c,
//!    security/integrity/evm/evm_crypto.c, security/integrity/ima/ima_api.c,
//!    security/integrity/ima/ima_appraise.c,
//!    security/integrity/ima/ima_crypto.c, security/integrity/ima/ima_fs.c,
//!    security/integrity/ima/ima_init.c, security/integrity/ima/ima_main.c,
//!    security/integrity/ima/ima_policy.c,
//!    security/integrity/ima/ima_queue.c,
//!    security/integrity/ima/ima_template_lib.c, security/ipe/eval.c,
//!    security/keys/trusted-keys/trusted_tpm1.c) and 2 `.h` files
//!    (include/crypto/hash_info.h, include/trace/events/tsm_mr.h).
//! 2. The object is no longer built: `git grep -n 'hash_info.o' --
//!    lib/crypto/Makefile` must print nothing (currently the
//!    `obj-$(if $(CONFIG_RUST),,$(CONFIG_CRYPTO_HASH_INFO))` line).
//! 3. The declaration is gone: `git grep -nw -e hash_algo_name
//!    -e hash_digest_size -- 'include/'` must print nothing.
//! 4. The C file is deleted together with the `lib/crypto/Makefile` entry.
//!    The Rust tables and their automatic GPL-only exports keep the symbol
//!    names unchanged, so no rename step is needed.
//!
//! # Divergence from C
//!
//! None. Both tables are const data produced by the deterministic
//! extraction script `rust/scripts/extract_hashinfo_table.py`, verified
//! byte for byte against `lib/crypto/hash_info.c` (L0102 table-file
//! rule): 23/23 strings and 23/23 digest sizes match. With
//! `CONFIG_RUST=y` the symbols are defined by `rust/kernel.o` instead of
//! `lib/crypto/hash_info.o`; name, GPL-only license and content stay
//! identical. The MODVERSIONS CRC may differ between the two states
//! (gendwarfksyms versions the Rust DWARF, genksyms the C declaration);
//! the gate B criteria compare name and license, not the CRC, the
//! `lib/bitrev.c` precedent.

/// A pointer to a NUL-terminated string literal, layout-compatible with
/// C's `const char *` (the pointee is `u8` because the kernel builds
/// with `-funsigned-char`, the G7 mapping). Rust never dereferences it;
/// only C consumers read the tables through `include/crypto/hash_info.h`.
#[repr(transparent)]
pub struct NamePtr(*const u8);

impl NamePtr {
    /// Points at the given NUL-terminated string literal.
    pub const fn from_literal(s: &'static core::ffi::CStr) -> Self {
        Self(s.as_ptr().cast::<u8>())
    }
}

// SAFETY: every `NamePtr` in the table points at a `'static` immutable
// string literal, and Rust never mutates or dereferences the pointee.
unsafe impl Sync for NamePtr {}

// BEGIN GENERATED TABLE (extract_hashinfo_table.py; do not edit)

const HASH_ALGO__LAST: usize = 23;

/// Hash algorithm names, indexed by enum hash_algo
/// (include/uapi/linux/hash_info.h).
#[no_mangle]
pub static hash_algo_name: [NamePtr; HASH_ALGO__LAST] = [
    // HASH_ALGO_MD4
    NamePtr::from_literal(c"md4"),
    // HASH_ALGO_MD5
    NamePtr::from_literal(c"md5"),
    // HASH_ALGO_SHA1
    NamePtr::from_literal(c"sha1"),
    // HASH_ALGO_RIPE_MD_160
    NamePtr::from_literal(c"rmd160"),
    // HASH_ALGO_SHA256
    NamePtr::from_literal(c"sha256"),
    // HASH_ALGO_SHA384
    NamePtr::from_literal(c"sha384"),
    // HASH_ALGO_SHA512
    NamePtr::from_literal(c"sha512"),
    // HASH_ALGO_SHA224
    NamePtr::from_literal(c"sha224"),
    // HASH_ALGO_RIPE_MD_128
    NamePtr::from_literal(c"rmd128"),
    // HASH_ALGO_RIPE_MD_256
    NamePtr::from_literal(c"rmd256"),
    // HASH_ALGO_RIPE_MD_320
    NamePtr::from_literal(c"rmd320"),
    // HASH_ALGO_WP_256
    NamePtr::from_literal(c"wp256"),
    // HASH_ALGO_WP_384
    NamePtr::from_literal(c"wp384"),
    // HASH_ALGO_WP_512
    NamePtr::from_literal(c"wp512"),
    // HASH_ALGO_TGR_128
    NamePtr::from_literal(c"tgr128"),
    // HASH_ALGO_TGR_160
    NamePtr::from_literal(c"tgr160"),
    // HASH_ALGO_TGR_192
    NamePtr::from_literal(c"tgr192"),
    // HASH_ALGO_SM3_256
    NamePtr::from_literal(c"sm3"),
    // HASH_ALGO_STREEBOG_256
    NamePtr::from_literal(c"streebog256"),
    // HASH_ALGO_STREEBOG_512
    NamePtr::from_literal(c"streebog512"),
    // HASH_ALGO_SHA3_256
    NamePtr::from_literal(c"sha3-256"),
    // HASH_ALGO_SHA3_384
    NamePtr::from_literal(c"sha3-384"),
    // HASH_ALGO_SHA3_512
    NamePtr::from_literal(c"sha3-512"),
];

/// Hash algorithm digest sizes in bytes, indexed by
/// enum hash_algo (include/uapi/linux/hash_info.h).
#[no_mangle]
pub static hash_digest_size: [core::ffi::c_int; HASH_ALGO__LAST] = [
    16, 16, 20, 20, 32, 48, 64, 28, 16, 32, 40, 32, 48, 64, 16, 20, 24, 32, 32, 64, 32, 48, 64,
];

// END GENERATED TABLE

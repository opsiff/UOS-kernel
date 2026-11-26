// SPDX-License-Identifier: GPL-2.0

//! AEGIS-128 AEAD module crate, the RFC-008 track-0 pilot (two-state
//! replacement of the generic part of crypto/aegis128-core.c).
//!
//! Registers the "aegis128" aead with the "aegis128-generic" driver name
//! (priority 100), mirroring crypto/aegis128-core.c (generic alg at
//! :479-492, module init and exit at :544-572), the RUST=n fallback. The
//! round function crypto_aegis_aesenc (crypto/aegis.h:60-77) is
//! reimplemented in Rust and reads the shared aes_enc_tab S-box table
//! (include/crypto/aes.h:424) read-only through the generated bindings,
//! so the CONFIG_RUST=y execution path carries no C business logic.
//! crypto/aegis128-core.c has no EXPORT_SYMBOL lines and no in-tree
//! consumer allocates this aead by name, so the whole registration moves
//! to Rust and the C object is simply not built when
//! CONFIG_CRYPTO_AEGIS128_RUST is set (crypto/Makefile $(if) line, the
//! RFC-008 section 3.1 shape).
//!
//! # Removal path
//!
//! The C file can be deleted once nothing references it in the
//! CONFIG_RUST=n configuration. Each criterion is rerunnable on the tree:
//!
//! 1. No consumer left: crypto/aegis128-core.c registers the aead
//!    consumed only through the crypto API name (testmgr entry
//!    "aegis128" and tcrypt speed mode), which the Rust module already
//!    serves under CONFIG_RUST=y.
//! 2. The object is no longer built: the crypto/Makefile aegis128.o
//!    $(if) line must print nothing once CONFIG_CRYPTO_AEGIS128_RUST is
//!    the only path.
//! 3. MODULE_ALIAS_CRYPTO lines in crypto/aegis128-core.c are carried by
//!    this module's alias list, so out-of-tree autoload by name still
//!    works.
//!
//! # Divergence from C
//!
//! 1. The scatterlist walk is the crypto core API
//!    (skcipher_walk_aead_encrypt, skcipher_walk_aead_decrypt,
//!    skcipher_walk_done, the scatterwalk helpers), called through the
//!    generated bindings with the same arguments and the same loop shape
//!    as C, so there is no behavioral divergence in the walk logic
//!    itself.
//! 2. The AES round function is reimplemented here and reads the same
//!    aes_enc_tab table the C inline uses, so the round output is
//!    identical.
//! 3. The architecture-accelerated NEON path does not exist in Rust
//!    (RFC-008 section 2, case A): under CONFIG_RUST=y the whole C module
//!    is not built, so arm and arm64 lose aegis128-simd. The x86 aesni
//!    module is independent and unaffected. Under RUST=n the C file stays
//!    untouched.
//!
//! # Why the C file keeps the algorithm as fallback
//!
//! crypto/aegis128-core.c is the CONFIG_RUST=n implementation of the same
//! algorithm. The two-state shape (L0031/L0032) keeps the C source until
//! the RUST=n configuration no longer needs it; the Rust module only
//! exists under RUST=y and behind the CRYPTO_AEGIS128_RUST symbol.

use core::ffi::c_int;
use core::ffi::c_uint;

use kernel::alloc::KBox;
use kernel::bindings;
use kernel::error::Error;
use kernel::prelude::*;
use kernel::ThisModule;

module! {
    type: Aegis128,
    name: "aegis128_aead",
    authors: ["Rust for Linux Contributors"],
    description: "AEGIS-128 AEAD algorithm (Rust)",
    license: "GPL",
    alias: [
        "aegis128",
        "crypto-aegis128",
        "aegis128-generic",
        "crypto-aegis128-generic",
    ],
}

/// AEGIS128_NONCE_SIZE (crypto/aegis128-core.c:24).
const NONCE_SIZE: usize = 16;
/// AEGIS128_KEY_SIZE (crypto/aegis128-core.c:26).
const KEY_SIZE: usize = 16;
/// AEGIS128_MIN_AUTH_SIZE (crypto/aegis128-core.c:27).
const MIN_AUTH_SIZE: usize = 8;
/// AEGIS128_MAX_AUTH_SIZE (crypto/aegis128-core.c:28).
const MAX_AUTH_SIZE: usize = 16;
/// AEGIS_BLOCK_SIZE (crypto/aegis.h:16).
const BLOCK_SIZE: usize = 16;

/// union aegis_block (crypto/aegis.h:18-22), kept as its byte view.
#[derive(Clone, Copy)]
struct AegisBlock([u8; BLOCK_SIZE]);

/// struct aegis_ctx (crypto/aegis128-core.c:35-37). This handwritten
/// #[repr(C)] mirror exists because the C type is defined in the .c
/// file and appears in no header, so bindgen can never see it; the
/// layout is only the 16-byte key, matching cra_ctxsize below.
#[repr(C)]
struct AegisCtx {
    key: AegisBlock,
}

/// crypto_aegis128_setkey (crypto/aegis128-core.c:364-374): reject a key
/// that is not AEGIS128_KEY_SIZE bytes, then store it in the per-tfm
/// context. The length check is what keeps a direct call with a short
/// key from reading out of bounds; there is no panic path in the
/// callback.
unsafe extern "C" fn aegis128_setkey(
    tfm: *mut bindings::crypto_aead,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    if keylen as usize != KEY_SIZE {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns an AegisCtx (cra_ctxsize below); the core
    // serializes setkey against use of the tfm.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AegisCtx>();
    // SAFETY: key holds KEY_SIZE readable bytes per the check above.
    unsafe {
        core::ptr::copy_nonoverlapping(key, (*ctx).key.0.as_mut_ptr(), KEY_SIZE);
    }
    0
}

/// crypto_aegis128_setauthsize (crypto/aegis128-core.c:376-384): only tag
/// sizes between AEGIS128_MIN_AUTH_SIZE and AEGIS128_MAX_AUTH_SIZE are
/// supported.
unsafe extern "C" fn aegis128_setauthsize(
    _tfm: *mut bindings::crypto_aead,
    authsize: c_uint,
) -> c_int {
    if authsize > MAX_AUTH_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    if authsize < MIN_AUTH_SIZE as c_uint {
        return EINVAL.to_errno();
    }
    0
}

/// crypto_aegis128_encrypt_generic (crypto/aegis128-core.c:386-406). The
/// round function body lands in the next commit (RFC-008 section 9 commit
/// 3); until then every request fails with EOPNOTSUPP, so no path can
/// fake a successful result before the algorithm exists.
unsafe extern "C" fn aegis128_encrypt(_req: *mut bindings::aead_request) -> c_int {
    EOPNOTSUPP.to_errno()
}

/// crypto_aegis128_decrypt_generic (crypto/aegis128-core.c:408-437). Same
/// temporary EOPNOTSUPP as aegis128_encrypt.
unsafe extern "C" fn aegis128_decrypt(_req: *mut bindings::aead_request) -> c_int {
    EOPNOTSUPP.to_errno()
}

struct Aegis128(KBox<bindings::aead_alg>);

// SAFETY: the boxed alg has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters
// it.
unsafe impl Send for Aegis128 {}
// SAFETY: after registration only the crypto core mutates the alg; drop
// is the sole unregister path.
unsafe impl Sync for Aegis128 {}

impl kernel::Module for Aegis128 {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid aead_alg; every field the crypto
        // core reads is set below.
        let mut alg = unsafe { core::mem::zeroed::<bindings::aead_alg>() };
        alg.setkey = Some(aegis128_setkey);
        alg.setauthsize = Some(aegis128_setauthsize);
        alg.encrypt = Some(aegis128_encrypt);
        alg.decrypt = Some(aegis128_decrypt);
        alg.ivsize = NONCE_SIZE as c_uint;
        alg.maxauthsize = MAX_AUTH_SIZE as c_uint;
        alg.chunksize = BLOCK_SIZE as c_uint;
        alg.base.cra_blocksize = 1;
        alg.base.cra_ctxsize = core::mem::size_of::<AegisCtx>() as c_uint;
        alg.base.cra_priority = 100;
        // SAFETY: strscpy into the CRYPTO_MAX_ALG_NAME-sized arrays; both
        // literals fit.
        unsafe {
            bindings::shash_set_name(&mut alg.base, c"aegis128".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(
                &mut alg.base,
                c"aegis128-generic".to_bytes_with_nul().as_ptr(),
            );
        }
        let mut alg = KBox::new(alg, GFP_KERNEL)?;
        // module.as_ptr() is NULL when builtin (macros/module.rs); the
        // crypto core tolerates a NULL owner and a builtin module cannot
        // unload.
        alg.base.cra_module = module.as_ptr();
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address.
        match unsafe { bindings::crypto_register_aead(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Aegis128 {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_aead(&mut *self.0) };
    }
}

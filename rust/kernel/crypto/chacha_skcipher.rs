// SPDX-License-Identifier: GPL-2.0

//! ChaCha20, XChaCha20, and XChaCha12 skcipher module crate, the first
//! RFC-006 track-0 item (two-state replacement of crypto/chacha.c).
//!
//! Registers the "chacha20", "xchacha20", and "xchacha12" skciphers with
//! the "chacha20-lib", "xchacha20-lib", and "xchacha12-lib" driver names
//! (priority 300), mirroring crypto/chacha.c (skcipher algs at :103-151,
//! init and fini at :154-161), the RUST=n fallback. The algorithm core
//! lives in [kernel::chacha] (D13, rust/kernel/chacha.rs), whose
//! chacha_crypt_rs and hchacha_block_rs entry points this module calls
//! directly, so the CONFIG_RUST=y execution path carries no C business
//! logic. crypto/chacha.c has no EXPORT_SYMBOL lines and no in-tree
//! consumer allocates these skciphers by name, so the whole registration
//! moves to Rust and the C object is simply not built when
//! CONFIG_CRYPTO_CHACHA20_RUST is set (crypto/Makefile $(if) line, the
//! RFC-006 U2 shape).
//!
//! # Removal path
//!
//! The C file can be deleted once nothing references it in the
//! CONFIG_RUST=n configuration. Each criterion is rerunnable on the tree:
//!
//! 1. No consumer left: crypto/chacha.c registers the three skciphers
//!    consumed only through the crypto API names (testmgr entries
//!    "chacha20", "xchacha12", "xchacha20" and tcrypt speed mode), which
//!    the Rust module already serves under CONFIG_RUST=y.
//! 2. The object is no longer built: the crypto/Makefile chacha.o $(if)
//!    line must print nothing once CONFIG_CRYPTO_CHACHA20_RUST is the
//!    only path.
//! 3. MODULE_ALIAS_CRYPTO lines in crypto/chacha.c are carried by this
//!    module's alias list, so out-of-tree autoload by name still works.
//!
//! # Divergence from C
//!
//! 1. The scatterlist walk is the crypto core API (skcipher_walk_virt and
//!    skcipher_walk_done), called through the generated bindings with the
//!    same arguments and the same loop shape as C, so there is no
//!    behavioral divergence in this file beyond the core already
//!    documented in [kernel::chacha].
//! 2. The architecture-accelerated ChaCha paths do not exist in Rust (see
//!    the [kernel::chacha] divergence note); both states of this module
//!    are unaffected because the C fallback keeps them under RUST=n.

use core::ffi::c_int;
use core::ffi::c_uint;

use kernel::alloc::KBox;
use kernel::bindings;
use kernel::chacha;
use kernel::error::Error;
use kernel::prelude::*;
use kernel::ThisModule;

module! {
    type: ChachaSkcipher,
    name: "chacha_skcipher",
    authors: ["Rust for Linux Contributors"],
    description: "ChaCha20, XChaCha20, and XChaCha12 stream ciphers (Rust)",
    license: "GPL",
    alias: [
        "chacha20",
        "crypto-chacha20",
        "chacha20-lib",
        "crypto-chacha20-lib",
        "xchacha20",
        "crypto-xchacha20",
        "xchacha20-lib",
        "crypto-xchacha20-lib",
        "xchacha12",
        "crypto-xchacha12",
        "xchacha12-lib",
        "crypto-xchacha12-lib",
    ],
}

/// ChaCha key size in bytes (CHACHA_KEY_SIZE).
const KEY_SIZE: usize = 32;
/// ChaCha IV size in bytes (CHACHA_IV_SIZE).
const IV_SIZE: usize = 16;
/// XChaCha IV size in bytes (XCHACHA_IV_SIZE).
const XCHACHA_IV_SIZE: usize = 32;
/// ChaCha block size in bytes (CHACHA_BLOCK_SIZE).
const BLOCK_SIZE: usize = 64;
/// ChaCha key word count (CHACHA_KEY_WORDS).
const KEY_WORDS: usize = 8;

/// The per-transformation context, mirroring struct chacha_ctx
/// (crypto/chacha.c:14-17): eight little-endian key words plus the round
/// count.
#[repr(C)]
struct ChachaCtx {
    key: [u32; KEY_WORDS],
    nrounds: c_int,
}

/// get_unaligned_le32 (linux/unaligned.h) equivalent: load one
/// little-endian 32-bit word without alignment requirements.
///
/// # Safety
///
/// p must point to at least 4 readable bytes.
unsafe fn get_unaligned_le32(p: *const u8) -> u32 {
    // SAFETY: the caller guarantees 4 readable bytes; a [u8; 4] read has
    // alignment 1, so no alignment requirement is introduced.
    u32::from_le_bytes(unsafe { core::ptr::read_unaligned(p.cast::<[u8; 4]>()) })
}

/// crypto_skcipher_ctx (include/crypto/internal/skcipher.h): the per-tfm
/// context the core carved out of cra_ctxsize.
///
/// # Safety
///
/// req must be a live skcipher request whose tfm owns a ChachaCtx of
/// exactly this layout (cra_ctxsize below).
unsafe fn req_ctx(req: *mut bindings::skcipher_request) -> *mut ChachaCtx {
    // SAFETY: req is live; base.tfm is the embedded crypto_tfm that
    // crypto_skcipher_reqtfm() recovers, and the helper returns its
    // __crt_ctx, which holds cra_ctxsize bytes carved out by the core.
    unsafe { bindings::crypto_tfm_ctx((*req).base.tfm) }.cast::<ChachaCtx>()
}

/// chacha_setkey (crypto/chacha.c:20-33): store the key as eight
/// little-endian words and the round count.
unsafe extern "C" fn chacha_setkey(
    tfm: *mut bindings::crypto_skcipher,
    key: *const u8,
    keysize: c_uint,
    nrounds: c_int,
) -> c_int {
    // The C setkey rejects a key that is not CHACHA_KEY_SIZE bytes; the
    // core also checks keysize against min/max_keysize first, but this
    // keeps a direct call with a short key from reading out of bounds
    // (landmine L7, no panic).
    if keysize as usize != KEY_SIZE {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns a ChachaCtx; the core serializes setkey against
    // use of the tfm and the callbacks only read the key afterwards.
    let ctx = unsafe { req_ctx_skcipher(tfm) };
    for i in 0..KEY_WORDS {
        // SAFETY: key holds KEY_SIZE readable bytes per the check above;
        // word i covers [4*i, 4*i+4) inside that range.
        unsafe {
            (*ctx).key[i] = get_unaligned_le32(key.add(i * 4));
        }
    }
    // SAFETY: same ownership as the key writes above.
    unsafe {
        (*ctx).nrounds = nrounds;
    }
    0
}

/// chacha20_setkey (crypto/chacha.c:36-39).
unsafe extern "C" fn chacha20_setkey(
    tfm: *mut bindings::crypto_skcipher,
    key: *const u8,
    keysize: c_uint,
) -> c_int {
    // SAFETY: the callback signature of the crypto core.
    unsafe { chacha_setkey(tfm, key, keysize, 20) }
}

/// chacha12_setkey (crypto/chacha.c:42-47).
unsafe extern "C" fn chacha12_setkey(
    tfm: *mut bindings::crypto_skcipher,
    key: *const u8,
    keysize: c_uint,
) -> c_int {
    // SAFETY: the callback signature of the crypto core.
    unsafe { chacha_setkey(tfm, key, keysize, 12) }
}

/// crypto_skcipher_ctx over the tfm the setkey callback receives.
///
/// # Safety
///
/// tfm must own a ChachaCtx of exactly this layout.
unsafe fn req_ctx_skcipher(tfm: *mut bindings::crypto_skcipher) -> *mut ChachaCtx {
    // SAFETY: base is the first member of crypto_skcipher, so the cast is
    // an identity; the helper returns the same __crt_ctx as above.
    unsafe { bindings::crypto_tfm_ctx(tfm.cast::<bindings::crypto_tfm>()) }.cast::<ChachaCtx>()
}

/// chacha_init (include/crypto/chacha.h): the four constants, the key,
/// the 32-bit stream position, then the 96-bit nonce.
///
/// # Safety
///
/// iv must point to at least IV_SIZE readable bytes.
unsafe fn chacha_init(state: &mut bindings::chacha_state, key: &[u32; KEY_WORDS], iv: *const u8) {
    state.x[0] = bindings::chacha_constants_CHACHA_CONSTANT_EXPA;
    state.x[1] = bindings::chacha_constants_CHACHA_CONSTANT_ND_3;
    state.x[2] = bindings::chacha_constants_CHACHA_CONSTANT_2_BY;
    state.x[3] = bindings::chacha_constants_CHACHA_CONSTANT_TE_K;
    state.x[4..12].copy_from_slice(key);
    // SAFETY: iv holds IV_SIZE readable bytes per the caller.
    unsafe {
        state.x[12] = get_unaligned_le32(iv);
        state.x[13] = get_unaligned_le32(iv.add(4));
        state.x[14] = get_unaligned_le32(iv.add(8));
        state.x[15] = get_unaligned_le32(iv.add(12));
    }
}

/// chacha_stream_xor (crypto/chacha.c:48-71): walk the request
/// scatterlists and XOR each chunk with the keystream. The last
/// (partial) chunk of the last walk segment is consumed fully; every
/// earlier chunk is rounded down to a block multiple, exactly like C.
///
/// # Safety
///
/// req must be a live request; ctx must be readable for the duration;
/// iv must point to IV_SIZE readable bytes.
unsafe fn chacha_stream_xor(
    req: *mut bindings::skcipher_request,
    ctx: *const ChachaCtx,
    iv: *const u8,
) -> c_int {
    let mut walk = bindings::skcipher_walk::default();
    // SAFETY: walk is owned by this call and only passed to the core;
    // req is the request being processed; atomic=false lets the core
    // sleep for bounce buffers, exactly like C.
    let mut err = unsafe { bindings::skcipher_walk_virt(&mut walk, req, false) };
    let mut state = bindings::chacha_state::default();
    // SAFETY: ctx is readable for the duration and iv holds IV_SIZE
    // readable bytes (both per the caller).
    unsafe {
        chacha_init(&mut state, &(*ctx).key, iv);
    }
    while walk.nbytes > 0 {
        let mut nbytes = walk.nbytes;
        if nbytes < walk.total {
            // round_down(nbytes, CHACHA_BLOCK_SIZE), a power of two.
            nbytes &= !(BLOCK_SIZE as c_uint - 1);
        }
        // SAFETY: the walk contract (include/crypto/skcipher.h) hands
        // nbytes writable bytes at dst and nbytes readable bytes at src;
        // nrounds is 12 or 20 because setkey only stores those.
        unsafe {
            chacha::chacha_crypt_rs(
                &mut state,
                walk.__bindgen_anon_2.dst.virt.addr.cast::<u8>(),
                walk.__bindgen_anon_1.src.virt.addr.cast::<u8>(),
                nbytes as usize,
                (*ctx).nrounds,
            );
        }
        // SAFETY: walk was initialized above; res is the number of bytes
        // of the current chunk not consumed (0 or one partial block).
        err = unsafe { bindings::skcipher_walk_done(&mut walk, (walk.nbytes - nbytes) as c_int) };
    }
    err
}

/// crypto_chacha_crypt (crypto/chacha.c:74-79): the chacha20 request IV
/// is the full 16-byte IV.
unsafe extern "C" fn crypto_chacha_crypt(req: *mut bindings::skcipher_request) -> c_int {
    // SAFETY: the request holds a ChachaCtx context and the core handed
    // it an IV of ivsize bytes (16 for chacha20).
    let ctx = unsafe { req_ctx(req) };
    let iv = unsafe { (*req).iv };
    // SAFETY: req, ctx, and iv satisfy chacha_stream_xor's contract.
    unsafe { chacha_stream_xor(req, ctx, iv) }
}

/// crypto_xchacha_crypt (crypto/chacha.c:82-101): derive the subkey with
/// HChaCha from the first 128 nonce bits, then build the real IV from
/// the two trailing 64-bit halves of the 32-byte XChaCha IV.
unsafe extern "C" fn crypto_xchacha_crypt(req: *mut bindings::skcipher_request) -> c_int {
    // SAFETY: the request holds a ChachaCtx context and the core handed
    // it an IV of ivsize bytes (32 for xchacha).
    let ctx = unsafe { req_ctx(req) };
    let iv = unsafe { (*req).iv };
    // SAFETY: ctx is readable for the duration and iv holds 32 readable
    // bytes (XCHACHA_IV_SIZE).
    let mut subctx = ChachaCtx {
        key: [0; KEY_WORDS],
        nrounds: unsafe { (*ctx).nrounds },
    };
    let mut state = bindings::chacha_state::default();
    // SAFETY: iv holds 32 readable bytes; the first 16 seed the state
    // with the original key exactly like C.
    unsafe {
        chacha_init(&mut state, &(*ctx).key, iv);
        // hchacha_block(&state, subctx.key, ctx->nrounds).
        chacha::hchacha_block_rs(&state, subctx.key.as_mut_ptr(), (*ctx).nrounds);
    }
    // memcpy(real_iv, iv + 24, 8); memcpy(real_iv + 8, iv + 16, 8);
    let mut real_iv = [0u8; IV_SIZE];
    // SAFETY: both copies stay inside the 32-byte IV and the 16-byte
    // real_iv, and byte copies need no alignment like the C memcpy.
    unsafe {
        core::ptr::copy_nonoverlapping(iv.add(24), real_iv.as_mut_ptr(), 8);
        core::ptr::copy_nonoverlapping(iv.add(16), real_iv.as_mut_ptr().add(8), 8);
    }
    // SAFETY: req is live, subctx is readable for the duration, and
    // real_iv holds IV_SIZE readable bytes.
    unsafe { chacha_stream_xor(req, &subctx, real_iv.as_ptr()) }
}

/// Fill one skcipher_alg with the chacha variant fields, mirroring the C
/// flat initializer. The fields the C leaves zeroed (walksize, statesize,
/// export/import/init/exit) stay zeroed.
fn fill_alg(
    alg: &mut bindings::skcipher_alg,
    name: &CStr,
    driver: &CStr,
    ivsize: usize,
    setkey: unsafe extern "C" fn(*mut bindings::crypto_skcipher, *const u8, c_uint) -> c_int,
    crypt: unsafe extern "C" fn(*mut bindings::skcipher_request) -> c_int,
) {
    alg.setkey = Some(setkey);
    alg.encrypt = Some(crypt);
    alg.decrypt = Some(crypt);
    // SAFETY: co is the skcipher_alg_common view of the anonymous
    // SKCIPHER_ALG_COMMON member; writing it before registration mirrors
    // the C flat initializer and races with nothing.
    unsafe {
        alg.__bindgen_anon_1.co.min_keysize = KEY_SIZE as c_uint;
        alg.__bindgen_anon_1.co.max_keysize = KEY_SIZE as c_uint;
        alg.__bindgen_anon_1.co.ivsize = ivsize as c_uint;
        alg.__bindgen_anon_1.co.chunksize = BLOCK_SIZE as c_uint;
        alg.__bindgen_anon_1.co.base.cra_priority = 300;
        alg.__bindgen_anon_1.co.base.cra_blocksize = 1;
        alg.__bindgen_anon_1.co.base.cra_ctxsize = core::mem::size_of::<ChachaCtx>() as c_uint;
        // strscpy into the CRYPTO_MAX_ALG_NAME-sized arrays; both
        // literals fit.
        bindings::shash_set_name(
            &mut alg.__bindgen_anon_1.co.base,
            name.to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(&mut alg.__bindgen_anon_1.co.base, driver.as_ptr().cast());
    }
}

struct ChachaSkcipher(KBox<[bindings::skcipher_alg; 3]>);

// SAFETY: the boxed array has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters
// them.
unsafe impl Send for ChachaSkcipher {}
// SAFETY: after registration only the crypto core mutates the algs; drop
// is the sole unregister path.
unsafe impl Sync for ChachaSkcipher {}

impl kernel::Module for ChachaSkcipher {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields valid skcipher_alg values; every field
        // the crypto core reads is set through fill_alg and the
        // assignments below.
        let a0 = unsafe { core::mem::zeroed::<bindings::skcipher_alg>() };
        let a1 = unsafe { core::mem::zeroed::<bindings::skcipher_alg>() };
        let a2 = unsafe { core::mem::zeroed::<bindings::skcipher_alg>() };
        let mut algs = KBox::new([a0, a1, a2], GFP_KERNEL)?;
        fill_alg(
            &mut algs[0],
            c"chacha20",
            c"chacha20-lib",
            IV_SIZE,
            chacha20_setkey,
            crypto_chacha_crypt,
        );
        fill_alg(
            &mut algs[1],
            c"xchacha20",
            c"xchacha20-lib",
            XCHACHA_IV_SIZE,
            chacha20_setkey,
            crypto_xchacha_crypt,
        );
        fill_alg(
            &mut algs[2],
            c"xchacha12",
            c"xchacha12-lib",
            XCHACHA_IV_SIZE,
            chacha12_setkey,
            crypto_xchacha_crypt,
        );
        // module.as_ptr() is NULL when builtin (macros/module.rs); the
        // crypto core tolerates a NULL owner and a builtin module cannot
        // unload.
        algs[0].__bindgen_anon_1.co.base.cra_module = module.as_ptr();
        algs[1].__bindgen_anon_1.co.base.cra_module = module.as_ptr();
        algs[2].__bindgen_anon_1.co.base.cra_module = module.as_ptr();
        // SAFETY: the boxed array has a stable heap address; register and
        // unregister use the same address; a partial failure is rolled
        // back by crypto_register_skciphers itself (crypto/skcipher.c
        // :735-748), so no alg survives a failed init.
        match unsafe { bindings::crypto_register_skciphers(algs.as_mut_ptr(), 3) } {
            0 => Ok(Self(algs)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for ChachaSkcipher {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_skciphers(self.0.as_mut_ptr(), 3) };
    }
}

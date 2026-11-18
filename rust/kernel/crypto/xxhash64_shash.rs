// SPDX-License-Identifier: GPL-2.0

//! xxHash64 shash module crate. Registers the "xxhash64" shash (driver
//! "xxhash64-generic"), mirroring crypto/xxhash_generic.c (xxhash64_* at
//! :20-67, MODULE_ALIAS_CRYPTO at :105-106), the RUST=n fallback.
use kernel::{bindings, prelude::*};

module! {
    type: Xxhash64Shash,
    name: "xxhash64_shash",
    authors: ["Rust for Linux Contributors"],
    description: "xxHash64 calculations wrapper for lib/xxhash.c (Rust)",
    license: "GPL",
    alias: [
        "xxhash64",
        "crypto-xxhash64",
        "xxhash64-generic",
        "crypto-xxhash64-generic",
    ],
}

unsafe extern "C" fn xxhash64_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is owned by this operation; ctx pointers are valid.
    let seed = unsafe { *bindings::crypto_shash_ctx((*desc).tfm).cast::<u64>() };
    let state = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::xxh64_state>();
    unsafe { bindings::xxh64_reset(state, seed) };
    0
}

unsafe extern "C" fn xxhash64_setkey(
    tfm: *mut bindings::crypto_shash,
    key: *const u8,
    keylen: c_uint,
) -> c_int {
    if keylen != size_of::<u64>() as c_uint {
        return EINVAL.to_errno();
    }
    // SAFETY: key holds XXHASH64_DIGEST_SIZE readable bytes; the C setkey
    // reads the seed little-endian (get_unaligned_le64, crypto/xxhash_generic.c:28).
    let seed = unsafe { u64::from_le_bytes(core::ptr::read_unaligned(key.cast::<[u8; 8]>())) };
    unsafe { *bindings::crypto_shash_ctx(tfm).cast::<u64>() = seed };
    0
}

unsafe extern "C" fn xxhash64_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    let state = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::xxh64_state>();
    // SAFETY: data holds len readable bytes when len is non-zero. A NULL data
    // with len 0 is valid: the crypto core reaches update through the default
    // finup (shash_default_finup, crypto/shash.c:89-95) on the final() path
    // (crypto_shash_final is crypto_shash_finup with NULL and 0,
    // include/crypto/hash.h:1015-1018), and the lib rejects it with -EINVAL
    // before touching the state.
    unsafe { bindings::xxh64_update(state, data.cast(), len as usize) };
    // The C shell discards the lib return and always returns 0
    // (crypto/xxhash_generic.c:41-49); mirror it, or the final() path above
    // would surface -EINVAL and fail the testmgr selftest.
    0
}

unsafe extern "C" fn xxhash64_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc ctx belongs to this operation.
    let state = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::xxh64_state>();
    let digest = unsafe { bindings::xxh64_digest(state) };
    // SAFETY: out holds XXHASH64_DIGEST_SIZE writable bytes; the C final
    // writes the digest little-endian (put_unaligned_le64, crypto/xxhash_generic.c:56).
    unsafe { core::ptr::write_unaligned(out.cast::<[u8; 8]>(), digest.to_le_bytes()) };
    0
}

struct Xxhash64Shash(KBox<bindings::shash_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Xxhash64Shash {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Xxhash64Shash {}

impl kernel::Module for Xxhash64Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        alg.init = Some(xxhash64_init);
        alg.update = Some(xxhash64_update);
        alg.final_ = Some(xxhash64_final);
        alg.setkey = Some(xxhash64_setkey);
        alg.descsize = size_of::<bindings::xxh64_state>() as c_uint;
        // SAFETY: shash_alg_halg returns the common hash part of alg.
        let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
        unsafe {
            (*halg).digestsize = 8; // XXHASH64_DIGEST_SIZE (crypto/xxhash_generic.c:10)
            (*halg).base.cra_priority = 100;
            (*halg).base.cra_flags = bindings::CRYPTO_ALG_OPTIONAL_KEY;
            (*halg).base.cra_blocksize = 32; // XXHASH64_BLOCK_SIZE (crypto/xxhash_generic.c:9)
            (*halg).base.cra_ctxsize = size_of::<u64>() as c_uint;
            // module.as_ptr() is NULL when builtin (macros/module.rs:519-522); the
            // crypto core tolerates NULL (crypto/algapi.c:21-26), builtin cannot unload.
            (*halg).base.cra_module = module.as_ptr();
            // No cra_init, like the C module: the crypto core zeroes the tfm
            // context, so the default seed is 0 (crypto/xxhash_generic.c:60-67).
            bindings::shash_set_name(&mut (*halg).base, c"xxhash64".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut (*halg).base, c"xxhash64-generic".as_ptr().cast());
        }
        // finup/digest stay NULL; the core installs shash_default_finup/digest
        // (crypto/shash.c:450-452), which match the C explicit digest: the
        // default digest is init plus update plus final, and init seeds from
        // the tfm context exactly like xxhash64_digest (crypto/xxhash_generic.c:60).
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_shash(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Xxhash64Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_shash(&mut *self.0) };
    }
}

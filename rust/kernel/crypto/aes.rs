// SPDX-License-Identifier: GPL-2.0

//! AES crypto API module crate for RFC-006 (cipher face) plus RFC-004
//! extension note 2 (shash, skcipher and aead faces, same registration
//! approach as the chacha line). Registers the "aes" cipher (driver
//! "aes-lib", priority 100), the "cmac(aes)", "xcbc(aes)" and "cbcmac(aes)"
//! shashes, the "ecb(aes)", "cbc(aes)", "cts(cbc(aes))", "ctr(aes)",
//! "xctr(aes)" and "xts(aes)" skciphers, and the "gcm(aes)",
//! "rfc4106(gcm(aes))" and "ccm(aes)" aeads (all driver names "*-aes-lib",
//! priority 110/300), mirroring crypto/aes.c (cipher alg :139-152, mac_algs
//! :154-210, skcipher_algs :608-723, aead_algs :999-1075, init/exit
//! :1077-1128), the RUST=n fallback. The key schedule, tables and all mode
//! functions stay in lib/crypto/aes.c; this module binds their exports, like
//! the sm4 generic cipher binds sm4_expandkey and sm4_crypt_block (sm4 U3
//! ruling), so none of the nine non-GPL exports in lib/crypto/aes.c move.

use kernel::{bindings, prelude::*};

module! {
    type: Aes,
    name: "aes",
    authors: ["Rust for Linux Contributors"],
    description: "Crypto API support for AES block cipher (Rust)",
    license: "GPL",
    alias: [
        "aes", "crypto-aes", "aes-lib", "crypto-aes-lib",
        "cmac(aes)", "crypto-cmac(aes)", "cmac-aes-lib", "crypto-cmac-aes-lib",
        "xcbc(aes)", "crypto-xcbc(aes)", "xcbc-aes-lib", "crypto-xcbc-aes-lib",
        "cbcmac(aes)", "crypto-cbcmac(aes)", "cbcmac-aes-lib", "crypto-cbcmac-aes-lib",
        "ecb(aes)", "crypto-ecb(aes)", "ecb-aes-lib", "crypto-ecb-aes-lib",
        "cbc(aes)", "crypto-cbc(aes)", "cbc-aes-lib", "crypto-cbc-aes-lib",
        "cts(cbc(aes))", "crypto-cts(cbc(aes))", "cts-cbc-aes-lib", "crypto-cts-cbc-aes-lib",
        "ctr(aes)", "crypto-ctr(aes)", "ctr-aes-lib", "crypto-ctr-aes-lib",
        "xctr(aes)", "crypto-xctr(aes)", "xctr-aes-lib", "crypto-xctr-aes-lib",
        "xts(aes)", "crypto-xts(aes)", "xts-aes-lib", "crypto-xts-aes-lib",
        "gcm(aes)", "crypto-gcm(aes)", "gcm-aes-lib", "crypto-gcm-aes-lib",
        "rfc4106(gcm(aes))", "crypto-rfc4106(gcm(aes))", "rfc4106-gcm-aes-lib",
        "crypto-rfc4106-gcm-aes-lib",
        "ccm(aes)", "crypto-ccm(aes)", "ccm-aes-lib", "crypto-ccm-aes-lib",
    ],
    // crypto/aes.c:1128: aes_cbcmac_update/aes_cbcmac_final are
    // EXPORT_SYMBOL_NS_GPL(..., "CRYPTO_INTERNAL") (lib/crypto/aes.c:728/738).
    imports_ns: ["CRYPTO_INTERNAL"],
}

// Temporary aligned buffer for the scatterlist walker, mirroring the
// u8 tmp[4 * AES_BLOCK_SIZE] __aligned(__alignof__(long)) in the C
// AES_CRYPT_SG macro (crypto/aes.c:266); long is 8 bytes on every
// architecture this module builds for.
#[repr(align(8))]
struct Aligned64([u8; 64]);

// Temporary aligned buffer for the cts and xts nonlinear paths, mirroring
// u8 tmp[2 * AES_BLOCK_SIZE] __aligned(__alignof__(long))
// (crypto/aes.c:426 and :549).
#[repr(align(8))]
struct Aligned32([u8; 32]);

// struct aes_rfc4106_key (crypto/aes.c:828-831) is file-private, so bindgen
// cannot see it; mirror its layout as repr(C) over the bound struct aes_gcm_key
// from crypto/aes-gcm.h plus the nonce tail.
#[repr(C)]
struct AesRfc4106Key {
    gcm: bindings::aes_gcm_key,
    nonce: [u8; 4],
}

// skcipher_request_is_linear_lowmem (crypto/aes.c:235-241): true when the
// request uses only a single scatterlist element and HIGHMEM is off. The
// scatterlist fields are only read here; the core owns the request.
fn skcipher_request_is_linear_lowmem(req: &bindings::skcipher_request) -> bool {
    !cfg!(CONFIG_HIGHMEM)
        && unsafe { (*req.dst).length >= req.cryptlen }
        && unsafe { (*req.src).length >= req.cryptlen }
}

// Rust mirror of the AES_CRYPT_SG macro (crypto/aes.c:259-321). Calls crypt
// zero or more times to process 'cryptlen' bytes starting at 'start_pos' into
// both scatterlists, preferring at least 4 blocks per call and bouncing
// through an aligned on-stack buffer when a segment is smaller than that.
//
// SAFETY: the caller must guarantee that dst and src each hold cryptlen
// bytes from start_pos on, that they describe either entirely different or
// entirely identical memory, and that crypt reads exactly n bytes from its
// src and writes exactly n bytes to its dst for every n it is called with.
unsafe fn crypt_sg(
    dst: *mut bindings::scatterlist,
    src: *mut bindings::scatterlist,
    cryptlen: c_uint,
    start_pos: c_uint,
    mut crypt: impl FnMut(*mut u8, *const u8, c_uint),
) {
    let mut remaining = cryptlen;
    let spos = start_pos;
    if remaining == 0 {
        return;
    }
    let mut dst_walk = core::mem::MaybeUninit::<bindings::scatter_walk>::uninit();
    let mut src_walk = core::mem::MaybeUninit::<bindings::scatter_walk>::uninit();
    let mut tmp = Aligned64([0; 64]);
    // SAFETY: the callers' contract above.
    unsafe {
        bindings::scatterwalk_start_at_pos(dst_walk.as_mut_ptr(), dst, spos);
        bindings::scatterwalk_start_at_pos(src_walk.as_mut_ptr(), src, spos);
        while remaining != 0 {
            let dst_avail = bindings::scatterwalk_clamp(dst_walk.as_mut_ptr(), remaining);
            let src_avail = bindings::scatterwalk_clamp(src_walk.as_mut_ptr(), remaining);
            let mut n = core::cmp::min(dst_avail, src_avail);
            if n < remaining {
                if n < (64 as c_uint) {
                    n = core::cmp::min(remaining, 64 as c_uint);
                    bindings::memcpy_from_scatterwalk(
                        tmp.0.as_mut_ptr().cast(),
                        src_walk.as_mut_ptr(),
                        n,
                    );
                    crypt(tmp.0.as_mut_ptr(), tmp.0.as_ptr(), n);
                    bindings::memcpy_to_scatterwalk(
                        dst_walk.as_mut_ptr(),
                        tmp.0.as_ptr().cast(),
                        n,
                    );
                    remaining -= n;
                    continue;
                }
                n = round_down(n, bindings::AES_BLOCK_SIZE);
            }
            bindings::scatterwalk_map(dst_walk.as_mut_ptr());
            let dst_virt = bindings::scatterwalk_addr(dst_walk.as_mut_ptr()) as *mut u8;
            // HIGHMEM in-place check (crypto/aes.c:298-310): when source and
            // destination overlap exactly, reuse the destination mapping so
            // the crypt function sees the same pointer for both.
            let in_place = cfg!(CONFIG_HIGHMEM)
                && offset_in_page((*src_walk.as_mut_ptr()).offset)
                    == offset_in_page((*dst_walk.as_mut_ptr()).offset)
                && bindings::sg_page((*src_walk.as_mut_ptr()).sg)
                    .add(((*src_walk.as_mut_ptr()).offset as usize) / bindings::PAGE_SIZE)
                    == bindings::sg_page((*dst_walk.as_mut_ptr()).sg)
                        .add(((*dst_walk.as_mut_ptr()).offset as usize) / bindings::PAGE_SIZE);
            let src_virt = if in_place {
                dst_virt
            } else {
                bindings::scatterwalk_map(src_walk.as_mut_ptr());
                bindings::scatterwalk_addr(src_walk.as_mut_ptr()) as *mut u8
            };
            crypt(dst_virt, src_virt, n);
            if src_virt != dst_virt {
                bindings::scatterwalk_unmap(src_walk.as_mut_ptr());
            }
            bindings::scatterwalk_advance(src_walk.as_mut_ptr(), n);
            bindings::scatterwalk_done_dst(dst_walk.as_mut_ptr(), n);
            remaining -= n;
        }
        bindings::memzero_explicit(tmp.0.as_mut_ptr().cast(), size_of::<Aligned64>());
    }
}

// offset_in_page(x): x & (PAGE_SIZE - 1) (include/linux/mm.h).
fn offset_in_page(x: c_uint) -> usize {
    (x as usize) & (bindings::PAGE_SIZE - 1)
}

// round_down(x, AES_BLOCK_SIZE) (include/linux/kernel.h).
fn round_down(x: c_uint, align: c_uint) -> c_uint {
    x & !(align - 1)
}

// Rust mirror of the AES_PROCESS_ASSOC_DATA macro (crypto/aes.c:327-344).
// Calls ad once per source scatterlist segment with the segment address and
// length until assoclen bytes have been consumed.
//
// SAFETY: the caller must guarantee that src holds assoclen bytes from its
// start and that ad reads exactly n bytes from its data argument for every
// n it is called with.
unsafe fn process_assoc_data(
    src: *mut bindings::scatterlist,
    assoclen: c_uint,
    mut ad: impl FnMut(*const u8, c_uint),
) {
    let mut remaining = assoclen;
    if remaining == 0 {
        return;
    }
    let mut walk = core::mem::MaybeUninit::<bindings::scatter_walk>::uninit();
    // SAFETY: the callers' contract above.
    unsafe {
        bindings::scatterwalk_start(walk.as_mut_ptr(), src);
        while remaining != 0 {
            let n = bindings::scatterwalk_next(walk.as_mut_ptr(), remaining);
            let addr = bindings::scatterwalk_addr(walk.as_mut_ptr());
            ad(addr as *const u8, n);
            bindings::scatterwalk_done_src(walk.as_mut_ptr(), n);
            remaining -= n;
        }
    }
}

// ---------------------------------------------------------------------------
// cipher "aes" (crypto/aes.c:26-46 and :139-152)
// ---------------------------------------------------------------------------

// crypto_aes_setkey (crypto/aes.c:26-32): aes_preparekey rejects a key of
// any length other than 16, 24 or 32 bytes with -EINVAL.
unsafe extern "C" fn aes_setkey(
    tfm: *mut bindings::crypto_tfm,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: tfm owns the tfm ctx, sized by cra_ctxsize; in_key holds
    // key_len readable bytes, gated by cia_min/max_keysize by the core
    // (crypto/cipher.c:48); aes_preparekey only writes through ctx.
    let ctx = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::aes_key>();
    unsafe { bindings::aes_preparekey(ctx, in_key, key_len as usize) }
}

// crypto_aes_encrypt (crypto/aes.c:34-39).
unsafe extern "C" fn aes_encrypt(tfm: *mut bindings::crypto_tfm, out: *mut u8, src: *const u8) {
    // SAFETY: tfm owns the tfm ctx, sized by cra_ctxsize; the key was
    // prepared by setkey before any encrypt; src holds AES_BLOCK_SIZE
    // readable bytes and out holds AES_BLOCK_SIZE writable bytes per the
    // cipher callback contract.
    let key = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::aes_key>();
    unsafe { bindings::aes_encrypt_blk(key, out, src) };
}

// crypto_aes_decrypt (crypto/aes.c:41-46).
unsafe extern "C" fn aes_decrypt(tfm: *mut bindings::crypto_tfm, out: *mut u8, src: *const u8) {
    // SAFETY: as in aes_encrypt.
    let key = unsafe { bindings::crypto_tfm_ctx(tfm) }.cast::<bindings::aes_key>();
    unsafe { bindings::aes_decrypt_blk(key, out, src) };
}

fn build_cipher_alg(module: &ThisModule) -> Result<KBox<bindings::crypto_alg>> {
    // SAFETY: zeroing yields a valid crypto_alg; every field the crypto core
    // reads is set below, matching the C initializer (crypto/aes.c:139-152).
    let z = unsafe { core::mem::zeroed::<bindings::crypto_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    unsafe {
        (*alg).cra_flags = bindings::CRYPTO_ALG_TYPE_CIPHER;
        (*alg).cra_blocksize = bindings::AES_BLOCK_SIZE;
        (*alg).cra_ctxsize = size_of::<bindings::aes_key>() as c_uint;
        (*alg).cra_priority = 100;
        // module.as_ptr() is NULL when builtin (macros/module.rs); the core
        // tolerates a NULL owner (crypto/algapi.c:25-34) and a builtin
        // module cannot unload.
        (*alg).cra_module = module.as_ptr();
        (*alg).cra_u.cipher.cia_min_keysize = bindings::AES_MIN_KEY_SIZE;
        (*alg).cra_u.cipher.cia_max_keysize = bindings::AES_MAX_KEY_SIZE;
        (*alg).cra_u.cipher.cia_setkey = Some(aes_setkey);
        (*alg).cra_u.cipher.cia_encrypt = Some(aes_encrypt);
        (*alg).cra_u.cipher.cia_decrypt = Some(aes_decrypt);
        bindings::shash_set_name(&mut *alg, c"aes".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut *alg, c"aes-lib".as_ptr().cast());
    }
    Ok(alg)
}

// ---------------------------------------------------------------------------
// shash mac algs: cmac(aes), xcbc(aes), cbcmac(aes) (crypto/aes.c:48-210)
// ---------------------------------------------------------------------------

// crypto_aes_cmac_setkey (crypto/aes.c:52-57): aes_cmac_preparekey rejects
// an invalid key length with -EINVAL.
#[cfg(CONFIG_CRYPTO_CMAC)]
unsafe extern "C" fn cmac_setkey(
    tfm: *mut bindings::crypto_shash,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: tfm owns the shash ctx, sized by cra_ctxsize; in_key holds
    // key_len readable bytes (the core gates key_len by the shash key size
    // range); aes_cmac_preparekey only writes through ctx.
    let ctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::aes_cmac_key>();
    unsafe { bindings::aes_cmac_preparekey(ctx, in_key, key_len as usize) }
}

// crypto_aes_xcbc_setkey (crypto/aes.c:59-67): XCBC-MAC is AES-128 only,
// checked explicitly like the C.
#[cfg(CONFIG_CRYPTO_XCBC)]
unsafe extern "C" fn xcbc_setkey(
    tfm: *mut bindings::crypto_shash,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    if key_len != bindings::AES_KEYSIZE_128 {
        return EINVAL.to_errno();
    }
    // SAFETY: as in cmac_setkey, with key_len checked to AES_KEYSIZE_128.
    let ctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::aes_cmac_key>();
    unsafe { bindings::aes_xcbcmac_preparekey(ctx, in_key) };
    0
}

// crypto_aes_cbcmac_setkey (crypto/aes.c:101-106).
#[cfg(CONFIG_CRYPTO_CCM)]
unsafe extern "C" fn cbcmac_setkey(
    tfm: *mut bindings::crypto_shash,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: as in cmac_setkey; aes_prepareenckey only writes through ctx.
    let ctx = unsafe { bindings::crypto_shash_ctx(tfm) }.cast::<bindings::aes_enckey>();
    unsafe { bindings::aes_prepareenckey(ctx, in_key, key_len as usize) }
}

// crypto_aes_cmac_init (crypto/aes.c:69-73). The desc ctx and the tfm key
// come from the shash framework; both live for the whole desc lifetime.
#[cfg(any(CONFIG_CRYPTO_CMAC, CONFIG_CRYPTO_XCBC))]
unsafe extern "C" fn cmac_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is the operation's shash_desc; its tfm points to the
    // prepared key (descsize and cra_ctxsize sized both parts).
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cmac_ctx>();
    let key = unsafe { bindings::crypto_shash_ctx((*desc).tfm) }.cast::<bindings::aes_cmac_key>();
    // SAFETY: aes_cmac_init stores a pointer to key in ctx and zeroes the
    // rest; key outlives desc per the shash contract.
    unsafe { bindings::aes_cmac_init(ctx, key) };
    0
}

// crypto_aes_cmac_update (crypto/aes.c:75-81).
#[cfg(any(CONFIG_CRYPTO_CMAC, CONFIG_CRYPTO_XCBC))]
unsafe extern "C" fn cmac_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: desc was initialized by cmac_init; data holds len readable
    // bytes per the shash update contract.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cmac_ctx>();
    unsafe { bindings::aes_cmac_update(ctx, data, len as usize) };
    0
}

// crypto_aes_cmac_final (crypto/aes.c:83-88). aes_cmac_final zeroizes ctx.
#[cfg(any(CONFIG_CRYPTO_CMAC, CONFIG_CRYPTO_XCBC))]
unsafe extern "C" fn cmac_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: desc was initialized and updated; out holds AES_BLOCK_SIZE
    // writable bytes per the shash final contract.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cmac_ctx>();
    unsafe { bindings::aes_cmac_final(ctx, out) };
    0
}

// crypto_aes_cmac_digest (crypto/aes.c:90-96): one-shot via aes_cmac.
#[cfg(any(CONFIG_CRYPTO_CMAC, CONFIG_CRYPTO_XCBC))]
unsafe extern "C" fn cmac_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: the tfm key was prepared by setkey; data holds len readable
    // bytes and out holds AES_BLOCK_SIZE writable bytes per the digest
    // contract; aes_cmac only reads the key.
    let key = unsafe { bindings::crypto_shash_ctx((*desc).tfm) }.cast::<bindings::aes_cmac_key>();
    unsafe { bindings::aes_cmac(key, data, len as usize, out) };
    0
}

// crypto_aes_cbcmac_init (crypto/aes.c:108-112).
#[cfg(CONFIG_CRYPTO_CCM)]
unsafe extern "C" fn cbcmac_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: as in cmac_init.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cbcmac_ctx>();
    let key = unsafe { bindings::crypto_shash_ctx((*desc).tfm) }.cast::<bindings::aes_enckey>();
    unsafe { bindings::aes_cbcmac_init(ctx, key) };
    0
}

// crypto_aes_cbcmac_update (crypto/aes.c:114-120).
#[cfg(CONFIG_CRYPTO_CCM)]
unsafe extern "C" fn cbcmac_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    // SAFETY: as in cmac_update.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cbcmac_ctx>();
    unsafe { bindings::aes_cbcmac_update(ctx, data, len as usize) };
    0
}

// crypto_aes_cbcmac_final (crypto/aes.c:122-127). aes_cbcmac_final zeroizes
// ctx.
#[cfg(CONFIG_CRYPTO_CCM)]
unsafe extern "C" fn cbcmac_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    // SAFETY: as in cmac_final.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cbcmac_ctx>();
    unsafe { bindings::aes_cbcmac_final(ctx, out) };
    0
}

// crypto_aes_cbcmac_digest (crypto/aes.c:129-137): init, update, final.
#[cfg(CONFIG_CRYPTO_CCM)]
unsafe extern "C" fn cbcmac_digest(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
    out: *mut u8,
) -> c_int {
    // SAFETY: as in cmac_digest, then update and final on the initialized
    // desc ctx.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<bindings::aes_cbcmac_ctx>();
    let key = unsafe { bindings::crypto_shash_ctx((*desc).tfm) }.cast::<bindings::aes_enckey>();
    unsafe {
        bindings::aes_cbcmac_init(ctx, key);
        bindings::aes_cbcmac_update(ctx, data, len as usize);
        bindings::aes_cbcmac_final(ctx, out);
    }
    0
}

// mac_algs[i] entries (crypto/aes.c:155-208): cmac(aes), xcbc(aes),
// cbcmac(aes), driver *-aes-lib, priority 300.
#[cfg(CONFIG_CRYPTO_CMAC)]
fn build_cmac_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: zeroing yields a valid shash_alg; every field the crypto core
    // reads is set below, matching the C initializer (crypto/aes.c:156-170).
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(cmac_setkey);
    alg.init = Some(cmac_init);
    alg.update = Some(cmac_update);
    alg.final_ = Some(cmac_final);
    alg.digest = Some(cmac_digest);
    // SAFETY: shash_alg_halg returns the common hash part of alg.
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    // SAFETY: halg is the common hash part of the unregistered alg; writing
    // its fields before registration races with nothing.
    unsafe {
        (*halg).digestsize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_blocksize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_ctxsize = size_of::<bindings::aes_cmac_key>() as c_uint;
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_module = module.as_ptr();
        (*alg).descsize = size_of::<bindings::aes_cmac_ctx>() as c_uint;
        bindings::shash_set_name(&mut (*halg).base, c"cmac(aes)".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"cmac-aes-lib".as_ptr().cast());
    }
    Ok(alg)
}

#[cfg(CONFIG_CRYPTO_XCBC)]
fn build_xcbc_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: as in build_cmac_alg; mirrors crypto/aes.c:173-191. xcbc
    // differs from cmac only in the preparekey function, like the C note at
    // crypto/aes.c:174-177.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(xcbc_setkey);
    alg.init = Some(cmac_init);
    alg.update = Some(cmac_update);
    alg.final_ = Some(cmac_final);
    alg.digest = Some(cmac_digest);
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_blocksize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_ctxsize = size_of::<bindings::aes_cmac_key>() as c_uint;
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_module = module.as_ptr();
        (*alg).descsize = size_of::<bindings::aes_cmac_ctx>() as c_uint;
        bindings::shash_set_name(&mut (*halg).base, c"xcbc(aes)".to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*halg).base, c"xcbc-aes-lib".as_ptr().cast());
    }
    Ok(alg)
}

#[cfg(CONFIG_CRYPTO_CCM)]
fn build_cbcmac_alg(module: &ThisModule) -> Result<KBox<bindings::shash_alg>> {
    // SAFETY: as in build_cmac_alg; mirrors crypto/aes.c:194-208.
    let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(cbcmac_setkey);
    alg.init = Some(cbcmac_init);
    alg.update = Some(cbcmac_update);
    alg.final_ = Some(cbcmac_final);
    alg.digest = Some(cbcmac_digest);
    let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
    unsafe {
        (*halg).digestsize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_blocksize = bindings::AES_BLOCK_SIZE;
        (*halg).base.cra_ctxsize = size_of::<bindings::aes_enckey>() as c_uint;
        (*halg).base.cra_priority = 300;
        (*halg).base.cra_module = module.as_ptr();
        (*alg).descsize = size_of::<bindings::aes_cbcmac_ctx>() as c_uint;
        bindings::shash_set_name(
            &mut (*halg).base,
            c"cbcmac(aes)".to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(&mut (*halg).base, c"cbcmac-aes-lib".as_ptr().cast());
    }
    Ok(alg)
}

// cfg-wrapped builders: None when the corresponding CONFIG_CRYPTO_* symbol
// is off, Some otherwise, mirroring the IS_ENABLED() guards in crypto/aes.c.
fn build_cmac(module: &ThisModule) -> Result<Option<KBox<bindings::shash_alg>>> {
    #[cfg(CONFIG_CRYPTO_CMAC)]
    {
        build_cmac_alg(module).map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_CMAC))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_xcbc(module: &ThisModule) -> Result<Option<KBox<bindings::shash_alg>>> {
    #[cfg(CONFIG_CRYPTO_XCBC)]
    {
        build_xcbc_alg(module).map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_XCBC))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_cbcmac(module: &ThisModule) -> Result<Option<KBox<bindings::shash_alg>>> {
    #[cfg(CONFIG_CRYPTO_CCM)]
    {
        build_cbcmac_alg(module).map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_CCM))]
    {
        let _ = module;
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// skcipher algs (crypto/aes.c:212-723)
// ---------------------------------------------------------------------------

// Config guards mirroring the IS_ENABLED() conditions of crypto/aes.c.
// cts(cbc(aes)) additionally excludes the architectures where a better
// implementation is expected via the "cts" template (crypto/aes.c:646-651).
#[cfg(any(
    CONFIG_CRYPTO_ECB,
    CONFIG_CRYPTO_CBC,
    all(
        CONFIG_CRYPTO_CTS,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )
))]
// crypto_aes_skcipher_setkey (crypto/aes.c:212-219).
unsafe extern "C" fn skcipher_setkey(
    tfm: *mut bindings::crypto_skcipher,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: tfm owns the skcipher ctx, sized by cra_ctxsize; in_key holds
    // key_len readable bytes, gated by min/max_keysize by the core;
    // aes_preparekey only writes through ctx.
    let ctx = unsafe { bindings::crypto_skcipher_ctx(tfm) }.cast::<bindings::aes_key>();
    unsafe { bindings::aes_preparekey(ctx, in_key, key_len as usize) }
}

// crypto_aes_skcipher_setenckey (crypto/aes.c:221-228).
#[cfg(any(CONFIG_CRYPTO_CTR, CONFIG_CRYPTO_XCTR))]
unsafe extern "C" fn skcipher_setenckey(
    tfm: *mut bindings::crypto_skcipher,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: as in skcipher_setkey; aes_prepareenckey only writes through
    // ctx.
    let ctx = unsafe { bindings::crypto_skcipher_ctx(tfm) }.cast::<bindings::aes_enckey>();
    unsafe { bindings::aes_prepareenckey(ctx, in_key, key_len as usize) }
}

// crypto_aes_xts_setkey (crypto/aes.c:514-525).
#[cfg(CONFIG_CRYPTO_XTS)]
unsafe extern "C" fn xts_setkey(
    tfm: *mut bindings::crypto_skcipher,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: tfm owns the skcipher ctx, sized by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_skcipher_ctx(tfm) }.cast::<bindings::aes_xts_key>();
    // SAFETY: reading tfm->base.crt_flags matches crypto_skcipher_get_flags.
    let flags = if unsafe { (*tfm).base.crt_flags & bindings::CRYPTO_TFM_REQ_FORBID_WEAK_KEYS } != 0
    {
        bindings::XTS_FORBID_WEAK_KEYS as c_int
    } else {
        0
    };
    // SAFETY: in_key holds key_len readable bytes; aes_xts_preparekey only
    // writes through ctx.
    unsafe { bindings::aes_xts_preparekey(ctx, in_key, key_len as usize, flags) }
}

// crypto_aes_ecb_encrypt (crypto/aes.c:348-358).
#[cfg(CONFIG_CRYPTO_ECB)]
unsafe extern "C" fn ecb_encrypt(req: *mut bindings::skcipher_request) -> c_int {
    // SAFETY: crypto_skcipher_reqtfm does container_of on the request the
    // core handed us; the tfm ctx was prepared by setkey.
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    // SAFETY: req is owned by this operation; only read here.
    let req = unsafe { &*req };
    if req.cryptlen % bindings::AES_BLOCK_SIZE != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: dst/src hold n bytes, n a multiple of AES_BLOCK_SIZE;
    // aes_ecb_encrypt_blk forwards to the lib aes_ecb_encrypt
    // (lib/crypto/aes.c:794) through a transparent-union-safe helper.
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_ecb_encrypt_blk(dst, src, n as usize, key)
    };
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, 0, f) };
    0
}

// crypto_aes_ecb_decrypt (crypto/aes.c:360-370).
#[cfg(CONFIG_CRYPTO_ECB)]
unsafe extern "C" fn ecb_decrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    let req = unsafe { &*req };
    if req.cryptlen % bindings::AES_BLOCK_SIZE != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: as in ecb_encrypt; aes_ecb_decrypt takes a plain
    // *const aes_key (lib/crypto/aes.c:811), no union involved.
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_ecb_decrypt(dst, src, n as usize, key)
    };
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, 0, f) };
    0
}

// crypto_aes_cbc_encrypt_sg and crypto_aes_cbc_decrypt_sg
// (crypto/aes.c:374-388).
#[cfg(any(
    CONFIG_CRYPTO_CBC,
    all(
        CONFIG_CRYPTO_CTS,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )
))]
unsafe fn cbc_crypt_sg(
    req: &bindings::skcipher_request,
    cryptlen: c_uint,
    key: *const bindings::aes_key,
    enc: bool,
) {
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        if enc {
            bindings::aes_cbc_encrypt_blk(dst, src, n as usize, req.iv, key);
        } else {
            bindings::aes_cbc_decrypt(dst, src, n as usize, req.iv, key);
        }
    };
    unsafe { crypt_sg(req.dst, req.src, cryptlen, 0, f) };
}

// crypto_aes_cbc_encrypt (crypto/aes.c:390-399).
#[cfg(CONFIG_CRYPTO_CBC)]
unsafe extern "C" fn cbc_encrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    let req = unsafe { &*req };
    if req.cryptlen % bindings::AES_BLOCK_SIZE != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: the key was prepared by setkey; cbc_crypt_sg passes iv and the
    // scatterlist contract from the request through to aes_cbc_encrypt.
    unsafe { cbc_crypt_sg(req, req.cryptlen, key, true) };
    0
}

// crypto_aes_cbc_decrypt (crypto/aes.c:401-410).
#[cfg(CONFIG_CRYPTO_CBC)]
unsafe extern "C" fn cbc_decrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    let req = unsafe { &*req };
    if req.cryptlen % bindings::AES_BLOCK_SIZE != 0 {
        return EINVAL.to_errno();
    }
    unsafe { cbc_crypt_sg(req, req.cryptlen, key, false) };
    0
}

// crypto_aes_cbc_cts_crypt_nonlinear (crypto/aes.c:419-451).
#[cfg(all(
    CONFIG_CRYPTO_CTS,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe fn cbc_cts_crypt_nonlinear(req: &bindings::skcipher_request, enc: bool) -> c_int {
    let key = unsafe {
        bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req as *const _ as *mut _))
    }
    .cast::<bindings::aes_key>();
    let mut main_len = req.cryptlen;
    let mut tmp = Aligned32([0; 32]);
    let tail_len;
    if main_len == bindings::AES_BLOCK_SIZE {
        // Single block is a special case that just does CBC.
        // SAFETY: as in cbc_encrypt.
        unsafe { cbc_crypt_sg(req, main_len, key, enc) };
        return 0;
    }
    // Just do the last two blocks separately (crypto/aes.c:436-438).
    tail_len = bindings::AES_BLOCK_SIZE + ((main_len - 1) % bindings::AES_BLOCK_SIZE) + 1;
    main_len -= tail_len;
    // SAFETY: main_len and tail_len are the same split the C uses; both are
    // non-zero here (cryptlen > AES_BLOCK_SIZE by the caller's check).
    unsafe {
        cbc_crypt_sg(req, main_len, key, enc);
        bindings::memcpy_from_sglist(tmp.0.as_mut_ptr().cast(), req.src, main_len, tail_len);
        if enc {
            bindings::aes_cbc_cts_encrypt_blk(
                tmp.0.as_mut_ptr(),
                tmp.0.as_ptr(),
                tail_len as usize,
                req.iv,
                key,
            );
        } else {
            bindings::aes_cbc_cts_decrypt(
                tmp.0.as_mut_ptr(),
                tmp.0.as_ptr(),
                tail_len as usize,
                req.iv,
                key,
            );
        }
        bindings::memcpy_to_sglist(req.dst, main_len, tmp.0.as_ptr().cast(), tail_len);
        bindings::memzero_explicit(tmp.0.as_mut_ptr().cast(), size_of::<Aligned32>());
    }
    0
}

// crypto_aes_cbc_cts_encrypt (crypto/aes.c:453-468).
#[cfg(all(
    CONFIG_CRYPTO_CTS,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn cbc_cts_encrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    let req = unsafe { &*req };
    if req.cryptlen < bindings::AES_BLOCK_SIZE {
        return EINVAL.to_errno();
    }
    if skcipher_request_is_linear_lowmem(req) {
        // Fast path: one contiguous lowmem buffer, like the C.
        // SAFETY: the dst and src pages are the single-element lowmem
        // scatterlists checked above; cryptlen bytes are valid in each.
        unsafe {
            bindings::aes_cbc_cts_encrypt_blk(
                bindings::sg_virt(req.dst) as *mut u8,
                bindings::sg_virt(req.src) as *const u8,
                req.cryptlen as usize,
                req.iv,
                key,
            );
        }
        return 0;
    }
    unsafe { cbc_cts_crypt_nonlinear(req, true) }
}

// crypto_aes_cbc_cts_decrypt (crypto/aes.c:470-485).
#[cfg(all(
    CONFIG_CRYPTO_CTS,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn cbc_cts_decrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_key>();
    let req = unsafe { &*req };
    if req.cryptlen < bindings::AES_BLOCK_SIZE {
        return EINVAL.to_errno();
    }
    if skcipher_request_is_linear_lowmem(req) {
        // SAFETY: as in cbc_cts_encrypt.
        unsafe {
            bindings::aes_cbc_cts_decrypt(
                bindings::sg_virt(req.dst) as *mut u8,
                bindings::sg_virt(req.src) as *const u8,
                req.cryptlen as usize,
                req.iv,
                key,
            );
        }
        return 0;
    }
    unsafe { cbc_cts_crypt_nonlinear(req, false) }
}

// crypto_aes_ctr_crypt (crypto/aes.c:489-497).
#[cfg(CONFIG_CRYPTO_CTR)]
unsafe extern "C" fn ctr_crypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_enckey>();
    let req = unsafe { &*req };
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_ctr_blk(dst, src, n as usize, req.iv, key)
    };
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, 0, f) };
    0
}

// crypto_aes_xctr_crypt (crypto/aes.c:501-510).
#[cfg(CONFIG_CRYPTO_XCTR)]
unsafe extern "C" fn xctr_crypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_enckey>();
    let req = unsafe { &*req };
    let mut ctr: u64 = 1;
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_xctr_blk(dst, src, n as usize, &mut ctr, req.iv, key)
    };
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, 0, f) };
    0
}

// aes_xts_crypt_wrapper (crypto/aes.c:527-537), shared by the linear and
// nonlinear xts paths; cont carries the ciphertext-stealing continuation
// state across crypt_sg segments.
#[cfg(CONFIG_CRYPTO_XTS)]
unsafe fn xts_crypt_sg(
    req: &bindings::skcipher_request,
    cryptlen: c_uint,
    key: *const bindings::aes_xts_key,
    enc: bool,
    cont: &mut bool,
) {
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        if enc {
            bindings::aes_xts_encrypt(dst, src, n as usize, req.iv, key, *cont);
        } else {
            bindings::aes_xts_decrypt(dst, src, n as usize, req.iv, key, *cont);
        }
        *cont = true;
    };
    unsafe { crypt_sg(req.dst, req.src, cryptlen, 0, f) };
}

// crypto_aes_xts_crypt_nonlinear (crypto/aes.c:544-574).
#[cfg(CONFIG_CRYPTO_XTS)]
unsafe fn xts_crypt_nonlinear(req: &bindings::skcipher_request, enc: bool) -> c_int {
    let key = unsafe {
        bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req as *const _ as *mut _))
    }
    .cast::<bindings::aes_xts_key>();
    let mut tmp = Aligned32([0; 32]);
    let mut main_len = req.cryptlen;
    let tail_len = main_len % bindings::AES_BLOCK_SIZE;
    let mut cont = false;
    if tail_len != 0 {
        // Ciphertext stealing: do the last two blocks separately, like the
        // C (crypto/aes.c:554-572). The tail goes through the on-stack tmp
        // buffer; cont carries the stealing state across both pieces.
        let tail = tail_len + bindings::AES_BLOCK_SIZE;
        main_len -= tail;
        // SAFETY: the dst/src scatterlist contract of the request holds for
        // both pieces of the split, like the C.
        unsafe {
            xts_crypt_sg(req, main_len, key, enc, &mut cont);
            bindings::memcpy_from_sglist(tmp.0.as_mut_ptr().cast(), req.src, main_len, tail);
            if enc {
                bindings::aes_xts_encrypt(
                    tmp.0.as_mut_ptr(),
                    tmp.0.as_ptr(),
                    tail as usize,
                    req.iv,
                    key,
                    cont,
                );
            } else {
                bindings::aes_xts_decrypt(
                    tmp.0.as_mut_ptr(),
                    tmp.0.as_ptr(),
                    tail as usize,
                    req.iv,
                    key,
                    cont,
                );
            }
            bindings::memcpy_to_sglist(req.dst, main_len, tmp.0.as_ptr().cast(), tail);
            bindings::memzero_explicit(tmp.0.as_mut_ptr().cast(), size_of::<Aligned32>());
        }
        return 0;
    }
    unsafe { xts_crypt_sg(req, main_len, key, enc, &mut cont) };
    0
}

// crypto_aes_xts_encrypt (crypto/aes.c:576-590).
#[cfg(CONFIG_CRYPTO_XTS)]
unsafe extern "C" fn xts_encrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_xts_key>();
    let req = unsafe { &*req };
    if req.cryptlen < bindings::AES_BLOCK_SIZE {
        return EINVAL.to_errno();
    }
    if skcipher_request_is_linear_lowmem(req) {
        // Fast path (crypto/aes.c:583-588).
        // SAFETY: single-element lowmem scatterlists; cryptlen bytes valid.
        unsafe {
            bindings::aes_xts_encrypt(
                bindings::sg_virt(req.dst) as *mut u8,
                bindings::sg_virt(req.src) as *const u8,
                req.cryptlen as usize,
                req.iv,
                key,
                false,
            );
        }
        return 0;
    }
    unsafe { xts_crypt_nonlinear(req, true) }
}

// crypto_aes_xts_decrypt (crypto/aes.c:592-606).
#[cfg(CONFIG_CRYPTO_XTS)]
unsafe extern "C" fn xts_decrypt(req: *mut bindings::skcipher_request) -> c_int {
    let key = unsafe { bindings::crypto_skcipher_ctx(bindings::crypto_skcipher_reqtfm(req)) }
        .cast::<bindings::aes_xts_key>();
    let req = unsafe { &*req };
    if req.cryptlen < bindings::AES_BLOCK_SIZE {
        return EINVAL.to_errno();
    }
    if skcipher_request_is_linear_lowmem(req) {
        // SAFETY: as in xts_encrypt.
        unsafe {
            bindings::aes_xts_decrypt(
                bindings::sg_virt(req.dst) as *mut u8,
                bindings::sg_virt(req.src) as *const u8,
                req.cryptlen as usize,
                req.iv,
                key,
                false,
            );
        }
        return 0;
    }
    unsafe { xts_crypt_nonlinear(req, false) }
}

// skcipher_algs entries (crypto/aes.c:608-723). The priority mirrors the C
// ternary per algorithm: the lib implementation outranks the arch
// accelerators on x86/RISCV/SPARC, else 110.
#[allow(clippy::too_many_arguments)]
fn build_skcipher_alg(
    module: &ThisModule,
    name: &CStr,
    driver: &CStr,
    priority: c_int,
    blocksize: c_uint,
    ctxsize: c_uint,
    min_keysize: c_uint,
    max_keysize: c_uint,
    ivsize: c_uint,
    chunksize: c_uint,
    setkey: unsafe extern "C" fn(*mut bindings::crypto_skcipher, *const u8, c_uint) -> c_int,
    encrypt: unsafe extern "C" fn(*mut bindings::skcipher_request) -> c_int,
    decrypt: unsafe extern "C" fn(*mut bindings::skcipher_request) -> c_int,
) -> Result<KBox<bindings::skcipher_alg>> {
    // SAFETY: zeroing yields a valid skcipher_alg; every field the crypto
    // core reads is set below, matching the C initializer.
    let z = unsafe { core::mem::zeroed::<bindings::skcipher_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(setkey);
    alg.encrypt = Some(encrypt);
    alg.decrypt = Some(decrypt);
    // SAFETY: __bindgen_anon_1 is bindgen's anonymous union; co is the named
    // skcipher_alg_common member, so writing it before registration matches
    // the C flat initializer.
    unsafe {
        alg.__bindgen_anon_1.co.min_keysize = min_keysize;
        alg.__bindgen_anon_1.co.max_keysize = max_keysize;
        alg.__bindgen_anon_1.co.ivsize = ivsize;
        alg.__bindgen_anon_1.co.chunksize = chunksize;
        alg.__bindgen_anon_1.co.base.cra_blocksize = blocksize;
        alg.__bindgen_anon_1.co.base.cra_ctxsize = ctxsize;
        alg.__bindgen_anon_1.co.base.cra_priority = priority;
        alg.__bindgen_anon_1.co.base.cra_module = module.as_ptr();
        bindings::shash_set_name(
            &mut alg.__bindgen_anon_1.co.base,
            name.to_bytes_with_nul().as_ptr(),
        );
        bindings::shash_set_driver_name(&mut alg.__bindgen_anon_1.co.base, driver.as_ptr().cast());
    }
    Ok(alg)
}

fn build_ecb(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(CONFIG_CRYPTO_ECB)]
    {
        build_skcipher_alg(
            module,
            c"ecb(aes)",
            c"ecb-aes-lib",
            if cfg!(any(CONFIG_RISCV, CONFIG_X86)) {
                500
            } else {
                110
            },
            bindings::AES_BLOCK_SIZE,
            size_of::<bindings::aes_key>() as c_uint,
            bindings::AES_MIN_KEY_SIZE,
            bindings::AES_MAX_KEY_SIZE,
            0,
            0,
            skcipher_setkey,
            ecb_encrypt,
            ecb_decrypt,
        )
        .map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_ECB))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_cbc(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(CONFIG_CRYPTO_CBC)]
    {
        build_skcipher_alg(
            module,
            c"cbc(aes)",
            c"cbc-aes-lib",
            if cfg!(any(CONFIG_RISCV, CONFIG_X86)) {
                500
            } else {
                110
            },
            bindings::AES_BLOCK_SIZE,
            size_of::<bindings::aes_key>() as c_uint,
            bindings::AES_MIN_KEY_SIZE,
            bindings::AES_MAX_KEY_SIZE,
            bindings::AES_BLOCK_SIZE,
            0,
            skcipher_setkey,
            cbc_encrypt,
            cbc_decrypt,
        )
        .map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_CBC))]
    {
        let _ = module;
        Ok(None)
    }
}

#[cfg(all(
    CONFIG_CRYPTO_CTS,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
fn build_cts_alg(module: &ThisModule) -> Result<KBox<bindings::skcipher_alg>> {
    build_skcipher_alg(
        module,
        c"cts(cbc(aes))",
        c"cts-cbc-aes-lib",
        if cfg!(any(CONFIG_RISCV, CONFIG_X86)) {
            500
        } else {
            110
        },
        bindings::AES_BLOCK_SIZE,
        size_of::<bindings::aes_key>() as c_uint,
        bindings::AES_MIN_KEY_SIZE,
        bindings::AES_MAX_KEY_SIZE,
        bindings::AES_BLOCK_SIZE,
        0,
        skcipher_setkey,
        cbc_cts_encrypt,
        cbc_cts_decrypt,
    )
}

fn build_cts(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(all(
        CONFIG_CRYPTO_CTS,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    ))]
    {
        build_cts_alg(module).map(Some)
    }
    #[cfg(not(all(
        CONFIG_CRYPTO_CTS,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_ctr(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(CONFIG_CRYPTO_CTR)]
    {
        build_skcipher_alg(
            module,
            c"ctr(aes)",
            c"ctr-aes-lib",
            if cfg!(any(CONFIG_RISCV, CONFIG_X86)) {
                500
            } else {
                110
            },
            1,
            size_of::<bindings::aes_enckey>() as c_uint,
            bindings::AES_MIN_KEY_SIZE,
            bindings::AES_MAX_KEY_SIZE,
            bindings::AES_BLOCK_SIZE,
            bindings::AES_BLOCK_SIZE,
            skcipher_setenckey,
            ctr_crypt,
            ctr_crypt,
        )
        .map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_CTR))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_xctr(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(CONFIG_CRYPTO_XCTR)]
    {
        build_skcipher_alg(
            module,
            c"xctr(aes)",
            c"xctr-aes-lib",
            if cfg!(CONFIG_X86) { 500 } else { 110 },
            1,
            size_of::<bindings::aes_enckey>() as c_uint,
            bindings::AES_MIN_KEY_SIZE,
            bindings::AES_MAX_KEY_SIZE,
            bindings::AES_BLOCK_SIZE,
            bindings::AES_BLOCK_SIZE,
            skcipher_setenckey,
            xctr_crypt,
            xctr_crypt,
        )
        .map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_XCTR))]
    {
        let _ = module;
        Ok(None)
    }
}

fn build_xts(module: &ThisModule) -> Result<Option<KBox<bindings::skcipher_alg>>> {
    #[cfg(CONFIG_CRYPTO_XTS)]
    {
        build_skcipher_alg(
            module,
            c"xts(aes)",
            c"xts-aes-lib",
            if cfg!(any(CONFIG_RISCV, CONFIG_SPARC, CONFIG_X86)) {
                500
            } else {
                110
            },
            bindings::AES_BLOCK_SIZE,
            size_of::<bindings::aes_xts_key>() as c_uint,
            2 * bindings::AES_MIN_KEY_SIZE,
            2 * bindings::AES_MAX_KEY_SIZE,
            bindings::AES_BLOCK_SIZE,
            0,
            xts_setkey,
            xts_encrypt,
            xts_decrypt,
        )
        .map(Some)
    }
    #[cfg(not(CONFIG_CRYPTO_XTS))]
    {
        let _ = module;
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// aead algs: gcm(aes), rfc4106(gcm(aes)), ccm(aes) (crypto/aes.c:725-1075)
// ---------------------------------------------------------------------------

// crypto_gcm_check_authsize (include/crypto/gcm.h:13-29).
fn gcm_check_authsize(authsize: c_uint) -> c_int {
    match authsize {
        4 | 8 | 12 | 13 | 14 | 15 | 16 => 0,
        _ => EINVAL.to_errno(),
    }
}

// crypto_rfc4106_check_authsize (include/crypto/gcm.h:34-47).
fn rfc4106_check_authsize(authsize: c_uint) -> c_int {
    match authsize {
        8 | 12 | 16 => 0,
        _ => EINVAL.to_errno(),
    }
}

// crypto_ipsec_check_assoclen (include/crypto/gcm.h:52-64).
fn ipsec_check_assoclen(assoclen: c_uint) -> c_int {
    match assoclen {
        16 | 20 => 0,
        _ => EINVAL.to_errno(),
    }
}

// crypto_aes_gcm_setkey (crypto/aes.c:727-735).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn gcm_setkey(
    tfm: *mut bindings::crypto_aead,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: tfm owns the aead ctx, sized by cra_ctxsize; in_key holds
    // key_len readable bytes, gated by maxauthsize/max_keysize by the core;
    // aes_gcm_preparekey only writes through ctx.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_gcm_key>();
    let authsize = unsafe { bindings::crypto_aead_authsize(tfm) };
    unsafe { bindings::aes_gcm_preparekey(ctx, in_key, key_len as usize, authsize as usize) }
}

// crypto_aes_gcm_setauthsize (crypto/aes.c:737-747).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn gcm_setauthsize(tfm: *mut bindings::crypto_aead, authsize: c_uint) -> c_int {
    if gcm_check_authsize(authsize) != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns the aead ctx, sized by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_gcm_key>();
    // Synchronize the tag length to the struct aes_gcm_key, like the C.
    // SAFETY: the ctx is exclusively owned by this tfm; setauthsize is
    // serialized against use of the tfm by the core.
    unsafe { (*ctx).authtag_len = authsize as usize };
    0
}

// crypto_aes_gcm_auth_update (crypto/aes.c:749-754).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe fn gcm_auth_update(
    ctx: *mut bindings::aes_gcm_ctx,
    src: *mut bindings::scatterlist,
    assoclen: c_uint,
) {
    let f = |data: *const u8, n: c_uint| unsafe {
        bindings::aes_gcm_auth_update(ctx, data, n as usize)
    };
    unsafe { process_assoc_data(src, assoclen, f) };
}

// crypto_aes_gcm_encrypt_common (crypto/aes.c:770-786).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe fn gcm_encrypt_common(
    req: &bindings::aead_request,
    key: *const bindings::aes_gcm_key,
    iv: *mut u8,
    assoclen: c_uint,
) -> c_int {
    let mut ctx = core::mem::MaybeUninit::<bindings::aes_gcm_ctx>::uninit();
    let mut authtag = [0u8; 16];
    let ctxp = ctx.as_mut_ptr();
    // SAFETY: ctx is writable; iv holds 12 readable bytes; key was prepared
    // by setkey and outlives the request.
    unsafe { bindings::aes_gcm_init(ctxp, iv, key) };
    // SAFETY: ctx was initialized; src holds assoclen readable bytes of
    // associated data per the aead request contract.
    unsafe { gcm_auth_update(ctxp, req.src, assoclen) };
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_gcm_encrypt_update(ctxp, dst, src, n as usize)
    };
    // SAFETY: dst and src hold cryptlen bytes from assoclen on per the aead
    // request contract; the ctx update matches the C segment split.
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, req.assoclen, f) };
    // SAFETY: ctx was initialized and all data processed; authtag holds 16
    // writable bytes; final zeroizes ctx.
    unsafe { bindings::aes_gcm_encrypt_final(ctxp, authtag.as_mut_ptr()) };
    // SAFETY: the dst scatterlist has room for the tag at
    // assoclen + cryptlen per the aead encrypt contract.
    unsafe {
        bindings::memcpy_to_sglist(
            req.dst,
            req.assoclen + req.cryptlen,
            authtag.as_ptr().cast(),
            (*key).authtag_len as c_uint,
        );
        bindings::memzero_explicit(authtag.as_mut_ptr().cast(), 16);
    }
    0
}

// crypto_aes_gcm_decrypt_common (crypto/aes.c:788-810).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe fn gcm_decrypt_common(
    req: &bindings::aead_request,
    key: *const bindings::aes_gcm_key,
    iv: *mut u8,
    assoclen: c_uint,
) -> c_int {
    let mut ctx = core::mem::MaybeUninit::<bindings::aes_gcm_ctx>::uninit();
    let mut authtag = [0u8; 16];
    let ctxp = ctx.as_mut_ptr();
    // crypto_aead_decrypt already checked cryptlen >= authtag_len, like the
    // C note (crypto/aes.c:800).
    let data_len = req.cryptlen - unsafe { (*key).authtag_len as c_uint };
    // SAFETY: as in gcm_encrypt_common.
    unsafe { bindings::aes_gcm_init(ctxp, iv, key) };
    unsafe { gcm_auth_update(ctxp, req.src, assoclen) };
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_gcm_decrypt_update(ctxp, dst, src, n as usize)
    };
    unsafe { crypt_sg(req.dst, req.src, data_len, req.assoclen, f) };
    // SAFETY: the stored tag sits at assoclen + data_len in src.
    unsafe {
        bindings::memcpy_from_sglist(
            authtag.as_mut_ptr().cast(),
            req.src,
            req.assoclen + data_len,
            (*key).authtag_len as c_uint,
        );
    }
    // SAFETY: ctx was initialized; final verifies the tag, returns
    // -EBADMSG on mismatch and zeroizes ctx either way.
    let err = unsafe { bindings::aes_gcm_decrypt_final(ctxp, authtag.as_ptr()) };
    unsafe { bindings::memzero_explicit(authtag.as_mut_ptr().cast(), 16) };
    err
}

// crypto_aes_gcm_encrypt (crypto/aes.c:812-818).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn gcm_encrypt(req: *mut bindings::aead_request) -> c_int {
    // SAFETY: crypto_aead_reqtfm does container_of on the request; the aead
    // ctx was prepared by setkey.
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_gcm_key>();
    // SAFETY: req is owned by this operation; iv holds ivsize readable bytes.
    let req = unsafe { &*req };
    unsafe { gcm_encrypt_common(req, key, req.iv, req.assoclen) }
}

// crypto_aes_gcm_decrypt (crypto/aes.c:820-826).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn gcm_decrypt(req: *mut bindings::aead_request) -> c_int {
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_gcm_key>();
    let req = unsafe { &*req };
    unsafe { gcm_decrypt_common(req, key, req.iv, req.assoclen) }
}

// crypto_aes_rfc4106_setkey (crypto/aes.c:833-847).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn rfc4106_setkey(
    tfm: *mut bindings::crypto_aead,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    if key_len < 4 {
        return EINVAL.to_errno();
    }
    let key_len = key_len - 4;
    // SAFETY: tfm owns the aead ctx, sized by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AesRfc4106Key>();
    // SAFETY: the last 4 bytes of in_key are the nonce; in_key holds
    // key_len + 4 readable bytes, gated by the core.
    unsafe {
        core::ptr::copy_nonoverlapping(in_key.add(key_len as usize), (*ctx).nonce.as_mut_ptr(), 4);
        let authsize = bindings::crypto_aead_authsize(tfm);
        bindings::aes_gcm_preparekey(&mut (*ctx).gcm, in_key, key_len as usize, authsize as usize)
    }
}

// crypto_aes_rfc4106_setauthsize (crypto/aes.c:849-860).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn rfc4106_setauthsize(
    tfm: *mut bindings::crypto_aead,
    authsize: c_uint,
) -> c_int {
    if rfc4106_check_authsize(authsize) != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns the aead ctx, sized by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AesRfc4106Key>();
    // SAFETY: as in gcm_setauthsize.
    unsafe { (*ctx).gcm.authtag_len = authsize as usize };
    0
}

// crypto_aes_rfc4106_encrypt (crypto/aes.c:862-875).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn rfc4106_encrypt(req: *mut bindings::aead_request) -> c_int {
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AesRfc4106Key>();
    let mut iv = [0u8; 12];
    let req = unsafe { &*req };
    if ipsec_check_assoclen(req.assoclen) != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: the nonce is in the key; req.iv holds GCM_RFC4106_IV_SIZE
    // readable bytes; iv is a local 12-byte buffer.
    unsafe {
        core::ptr::copy_nonoverlapping((*key).nonce.as_ptr(), iv.as_mut_ptr(), 4);
        core::ptr::copy_nonoverlapping(req.iv, iv.as_mut_ptr().add(4), 8);
    }
    // SAFETY: the gcm key part was prepared by setkey; the assoc data is the
    // first assoclen - 8 bytes of src, like the C.
    unsafe { gcm_encrypt_common(req, &(*key).gcm, iv.as_mut_ptr(), req.assoclen - 8) }
}

// crypto_aes_rfc4106_decrypt (crypto/aes.c:877-890).
#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn rfc4106_decrypt(req: *mut bindings::aead_request) -> c_int {
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<AesRfc4106Key>();
    let mut iv = [0u8; 12];
    let req = unsafe { &*req };
    if ipsec_check_assoclen(req.assoclen) != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: as in rfc4106_encrypt.
    unsafe {
        core::ptr::copy_nonoverlapping((*key).nonce.as_ptr(), iv.as_mut_ptr(), 4);
        core::ptr::copy_nonoverlapping(req.iv, iv.as_mut_ptr().add(4), 8);
    }
    unsafe { gcm_decrypt_common(req, &(*key).gcm, iv.as_mut_ptr(), req.assoclen - 8) }
}

// crypto_aes_ccm_setkey (crypto/aes.c:894-902).
#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn ccm_setkey(
    tfm: *mut bindings::crypto_aead,
    in_key: *const u8,
    key_len: c_uint,
) -> c_int {
    // SAFETY: as in gcm_setkey; aes_ccm_preparekey only writes through ctx.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_ccm_key>();
    let authsize = unsafe { bindings::crypto_aead_authsize(tfm) };
    unsafe { bindings::aes_ccm_preparekey(ctx, in_key, key_len as usize, authsize as usize) }
}

// crypto_aes_ccm_setauthsize (crypto/aes.c:904-914): CCM accepts even tag
// lengths from 4 to 16.
#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn ccm_setauthsize(tfm: *mut bindings::crypto_aead, authsize: c_uint) -> c_int {
    if authsize < 4 || authsize > 16 || authsize % 2 != 0 {
        return EINVAL.to_errno();
    }
    // SAFETY: tfm owns the aead ctx, sized by cra_ctxsize.
    let ctx = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_ccm_key>();
    // SAFETY: as in gcm_setauthsize.
    unsafe { (*ctx).authtag_len = authsize as usize };
    0
}

// crypto_aes_ccm_init (crypto/aes.c:916-940).
#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe fn ccm_init(
    ctx: *mut bindings::aes_ccm_ctx,
    req: &bindings::aead_request,
    data_len: c_uint,
    key: *const bindings::aes_ccm_key,
) -> c_int {
    // CCM accepts a variable-length nonce between 7 and 13 bytes; iv[0]
    // carries 14 - nonce_len (crypto/aes.c:925-931).
    let nonce_len = 14 - unsafe { *req.iv } as c_int;
    if nonce_len < 7 || nonce_len > 13 {
        return EINVAL.to_errno();
    }
    // SAFETY: req.iv holds ivsize readable bytes (16 for ccm).
    let nonce = unsafe { req.iv.add(1) };
    // SAFETY: ctx is writable; aes_ccm_init only writes through ctx.
    let err = unsafe {
        bindings::aes_ccm_init(
            ctx,
            data_len as u64,
            req.assoclen as u64,
            nonce,
            nonce_len as usize,
            key,
        )
    };
    if err != 0 {
        return err;
    }
    let f = |data: *const u8, n: c_uint| unsafe {
        bindings::aes_ccm_auth_update(ctx, data, n as usize)
    };
    // SAFETY: ctx was initialized; src holds assoclen readable bytes.
    unsafe { process_assoc_data(req.src, req.assoclen, f) };
    0
}

// crypto_aes_ccm_encrypt (crypto/aes.c:956-974).
#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn ccm_encrypt(req: *mut bindings::aead_request) -> c_int {
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_ccm_key>();
    let mut ctx = core::mem::MaybeUninit::<bindings::aes_ccm_ctx>::uninit();
    let mut authtag = [0u8; 16];
    let req = unsafe { &*req };
    let ctxp = ctx.as_mut_ptr();
    let err = unsafe { ccm_init(ctxp, req, req.cryptlen, key) };
    if err != 0 {
        return err;
    }
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_ccm_encrypt_update(ctxp, dst, src, n as usize)
    };
    // SAFETY: dst and src hold cryptlen bytes from assoclen on per the aead
    // request contract.
    unsafe { crypt_sg(req.dst, req.src, req.cryptlen, req.assoclen, f) };
    // SAFETY: ctx was initialized; final writes the tag and zeroizes ctx.
    unsafe { bindings::aes_ccm_encrypt_final(ctxp, authtag.as_mut_ptr()) };
    // SAFETY: the dst scatterlist has room for the tag at
    // assoclen + cryptlen per the aead encrypt contract.
    unsafe {
        bindings::memcpy_to_sglist(
            req.dst,
            req.assoclen + req.cryptlen,
            authtag.as_ptr().cast(),
            (*key).authtag_len as c_uint,
        );
        bindings::memzero_explicit(authtag.as_mut_ptr().cast(), 16);
    }
    0
}

// crypto_aes_ccm_decrypt (crypto/aes.c:976-997).
#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
unsafe extern "C" fn ccm_decrypt(req: *mut bindings::aead_request) -> c_int {
    let tfm = unsafe { bindings::crypto_aead_reqtfm(req) };
    let key = unsafe { bindings::crypto_aead_ctx(tfm) }.cast::<bindings::aes_ccm_key>();
    let mut ctx = core::mem::MaybeUninit::<bindings::aes_ccm_ctx>::uninit();
    let mut authtag = [0u8; 16];
    let req = unsafe { &*req };
    let ctxp = ctx.as_mut_ptr();
    // crypto_aead_decrypt already checked cryptlen >= authtag_len.
    let data_len = req.cryptlen - unsafe { (*key).authtag_len as c_uint };
    let err = unsafe { ccm_init(ctxp, req, data_len, key) };
    if err != 0 {
        return err;
    }
    let f = |dst: *mut u8, src: *const u8, n: c_uint| unsafe {
        bindings::aes_ccm_decrypt_update(ctxp, dst, src, n as usize)
    };
    unsafe { crypt_sg(req.dst, req.src, data_len, req.assoclen, f) };
    // SAFETY: the stored tag sits at assoclen + data_len in src.
    unsafe {
        bindings::memcpy_from_sglist(
            authtag.as_mut_ptr().cast(),
            req.src,
            req.assoclen + data_len,
            (*key).authtag_len as c_uint,
        );
    }
    // SAFETY: ctx was initialized; final verifies the tag and zeroizes ctx.
    let err = unsafe { bindings::aes_ccm_decrypt_final(ctxp, authtag.as_ptr()) };
    unsafe { bindings::memzero_explicit(authtag.as_mut_ptr().cast(), 16) };
    err
}

// aead_algs entries (crypto/aes.c:999-1075). All driver names *-aes-lib,
// priority 110, blocksize 1.
#[allow(clippy::too_many_arguments)]
fn build_aead_alg(
    module: &ThisModule,
    name: &CStr,
    driver: &CStr,
    ctxsize: c_uint,
    ivsize: c_uint,
    maxauthsize: c_uint,
    chunksize: c_uint,
    setkey: unsafe extern "C" fn(*mut bindings::crypto_aead, *const u8, c_uint) -> c_int,
    setauthsize: unsafe extern "C" fn(*mut bindings::crypto_aead, c_uint) -> c_int,
    encrypt: unsafe extern "C" fn(*mut bindings::aead_request) -> c_int,
    decrypt: unsafe extern "C" fn(*mut bindings::aead_request) -> c_int,
) -> Result<KBox<bindings::aead_alg>> {
    // SAFETY: zeroing yields a valid aead_alg; every field the crypto core
    // reads is set below, matching the C initializer.
    let z = unsafe { core::mem::zeroed::<bindings::aead_alg>() };
    let mut alg = KBox::new(z, GFP_KERNEL)?;
    alg.setkey = Some(setkey);
    alg.setauthsize = Some(setauthsize);
    alg.encrypt = Some(encrypt);
    alg.decrypt = Some(decrypt);
    alg.ivsize = ivsize;
    alg.maxauthsize = maxauthsize;
    alg.chunksize = chunksize;
    // SAFETY: base is the common crypto_alg part of the unregistered alg.
    unsafe {
        (*alg).base.cra_blocksize = 1;
        (*alg).base.cra_ctxsize = ctxsize;
        (*alg).base.cra_priority = 110;
        (*alg).base.cra_module = module.as_ptr();
        bindings::shash_set_name(&mut (*alg).base, name.to_bytes_with_nul().as_ptr());
        bindings::shash_set_driver_name(&mut (*alg).base, driver.as_ptr().cast());
    }
    Ok(alg)
}

#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
fn build_gcm_alg(module: &ThisModule) -> Result<KBox<bindings::aead_alg>> {
    build_aead_alg(
        module,
        c"gcm(aes)",
        c"gcm-aes-lib",
        size_of::<bindings::aes_gcm_key>() as c_uint,
        bindings::GCM_AES_IV_SIZE,
        bindings::AES_BLOCK_SIZE,
        bindings::AES_BLOCK_SIZE,
        gcm_setkey,
        gcm_setauthsize,
        gcm_encrypt,
        gcm_decrypt,
    )
}

fn build_gcm(module: &ThisModule) -> Result<Option<KBox<bindings::aead_alg>>> {
    #[cfg(all(
        CONFIG_CRYPTO_GCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    ))]
    {
        build_gcm_alg(module).map(Some)
    }
    #[cfg(not(all(
        CONFIG_CRYPTO_GCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )))]
    {
        let _ = module;
        Ok(None)
    }
}

#[cfg(all(
    CONFIG_CRYPTO_GCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
fn build_rfc4106_alg(module: &ThisModule) -> Result<KBox<bindings::aead_alg>> {
    build_aead_alg(
        module,
        c"rfc4106(gcm(aes))",
        c"rfc4106-gcm-aes-lib",
        size_of::<AesRfc4106Key>() as c_uint,
        bindings::GCM_RFC4106_IV_SIZE,
        bindings::AES_BLOCK_SIZE,
        bindings::AES_BLOCK_SIZE,
        rfc4106_setkey,
        rfc4106_setauthsize,
        rfc4106_encrypt,
        rfc4106_decrypt,
    )
}

fn build_rfc4106(module: &ThisModule) -> Result<Option<KBox<bindings::aead_alg>>> {
    #[cfg(all(
        CONFIG_CRYPTO_GCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    ))]
    {
        build_rfc4106_alg(module).map(Some)
    }
    #[cfg(not(all(
        CONFIG_CRYPTO_GCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )))]
    {
        let _ = module;
        Ok(None)
    }
}

#[cfg(all(
    CONFIG_CRYPTO_CCM,
    not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
))]
fn build_ccm_alg(module: &ThisModule) -> Result<KBox<bindings::aead_alg>> {
    build_aead_alg(
        module,
        c"ccm(aes)",
        c"ccm-aes-lib",
        size_of::<bindings::aes_ccm_key>() as c_uint,
        16,
        16,
        bindings::AES_BLOCK_SIZE,
        ccm_setkey,
        ccm_setauthsize,
        ccm_encrypt,
        ccm_decrypt,
    )
}

fn build_ccm(module: &ThisModule) -> Result<Option<KBox<bindings::aead_alg>>> {
    #[cfg(all(
        CONFIG_CRYPTO_CCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    ))]
    {
        build_ccm_alg(module).map(Some)
    }
    #[cfg(not(all(
        CONFIG_CRYPTO_CCM,
        not(any(CONFIG_ARM, CONFIG_ARM64, CONFIG_PPC, CONFIG_S390, CONFIG_SPARC))
    )))]
    {
        let _ = module;
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// module init/exit (crypto/aes.c:1077-1128)
// ---------------------------------------------------------------------------

struct Aes {
    cipher: KBox<bindings::crypto_alg>,
    macs: [Option<KBox<bindings::shash_alg>>; 3],
    skciphers: [Option<KBox<bindings::skcipher_alg>>; 6],
    aeads: [Option<KBox<bindings::aead_alg>>; 3],
}

// SAFETY: each pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointers; only drop unregisters them.
unsafe impl Send for Aes {}
// SAFETY: after registration only the crypto core mutates the algs; drop is
// the sole unregister path.
unsafe impl Sync for Aes {}

impl kernel::Module for Aes {
    fn init(module: &'static ThisModule) -> Result<Self> {
        let mut cipher = build_cipher_alg(module)?;
        let mut macs = [
            build_cmac(module)?,
            build_xcbc(module)?,
            build_cbcmac(module)?,
        ];
        let mut skciphers = [
            build_ecb(module)?,
            build_cbc(module)?,
            build_cts(module)?,
            build_ctr(module)?,
            build_xctr(module)?,
            build_xts(module)?,
        ];
        let mut aeads = [
            build_gcm(module)?,
            build_rfc4106(module)?,
            build_ccm(module)?,
        ];

        // Register in the order of crypto_aes_mod_init (crypto/aes.c:1077-
        // 1101), with the same partial-failure rollback: each face rolls
        // back only what the C rollback labels unregister.
        // SAFETY: the boxed algs have stable heap addresses; register and
        // unregister use the same addresses; the rollback below mirrors the
        // C goto chain.
        let ret = unsafe { bindings::crypto_register_alg(&mut *cipher) };
        if ret != 0 {
            return Err(Error::from_errno(ret));
        }
        let mut nmacs = 0;
        for alg in macs.iter_mut().flatten() {
            let ret = unsafe { bindings::crypto_register_shash(&mut **alg) };
            if ret != 0 {
                for a in macs[..nmacs].iter_mut().flatten() {
                    // SAFETY: registered above, still valid.
                    unsafe { bindings::crypto_unregister_shash(&mut **a) };
                }
                // SAFETY: registered above, still valid.
                unsafe { bindings::crypto_unregister_alg(&mut *cipher) };
                return Err(Error::from_errno(ret));
            }
            nmacs += 1;
        }
        let mut nskciphers = 0;
        for alg in skciphers.iter_mut().flatten() {
            let ret = unsafe { bindings::crypto_register_skcipher(&mut **alg) };
            if ret != 0 {
                for a in skciphers[..nskciphers].iter_mut().flatten() {
                    unsafe { bindings::crypto_unregister_skcipher(&mut **a) };
                }
                for a in macs.iter_mut().flatten() {
                    unsafe { bindings::crypto_unregister_shash(&mut **a) };
                }
                unsafe { bindings::crypto_unregister_alg(&mut *cipher) };
                return Err(Error::from_errno(ret));
            }
            nskciphers += 1;
        }
        let mut naeads = 0;
        for alg in aeads.iter_mut().flatten() {
            let ret = unsafe { bindings::crypto_register_aead(&mut **alg) };
            if ret != 0 {
                for a in aeads[..naeads].iter_mut().flatten() {
                    unsafe { bindings::crypto_unregister_aead(&mut **a) };
                }
                for a in skciphers.iter_mut().flatten() {
                    unsafe { bindings::crypto_unregister_skcipher(&mut **a) };
                }
                for a in macs.iter_mut().flatten() {
                    unsafe { bindings::crypto_unregister_shash(&mut **a) };
                }
                unsafe { bindings::crypto_unregister_alg(&mut *cipher) };
                return Err(Error::from_errno(ret));
            }
            naeads += 1;
        }

        Ok(Self {
            cipher,
            macs,
            skciphers,
            aeads,
        })
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        // SAFETY: each pointee was registered by init and is still valid;
        // the order mirrors crypto_aes_mod_exit (crypto/aes.c:1117-1127):
        // aeads, then skciphers, then macs, then the cipher.
        unsafe {
            for a in self.aeads.iter_mut().rev().flatten() {
                bindings::crypto_unregister_aead(&mut **a);
            }
            for a in self.skciphers.iter_mut().rev().flatten() {
                bindings::crypto_unregister_skcipher(&mut **a);
            }
            for a in self.macs.iter_mut().rev().flatten() {
                bindings::crypto_unregister_shash(&mut **a);
            }
            bindings::crypto_unregister_alg(&mut *self.cipher);
        }
    }
}

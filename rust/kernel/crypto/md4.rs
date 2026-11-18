// SPDX-License-Identifier: GPL-2.0

//! MD4 shash module crate for RFC-004. Registers the "md4" shash
//! (driver "md4-generic"), mirroring crypto/md4.c (md4_* at :36-234,
//! MODULE_ALIAS_CRYPTO at :241), the RUST=n fallback.

use kernel::{bindings, prelude::*};

// MD4_DIGEST_SIZE and MD4_HMAC_BLOCK_SIZE (crypto/md4.c:31-32).
const MD4_DIGEST_SIZE: usize = 16;
const MD4_BLOCK_SIZE: usize = 64;

// struct md4_ctx (crypto/md4.c:36-40); the shash core keeps one per
// in-flight operation and passes it through shash_desc_ctx. block holds raw
// input bytes, parsed little-endian by md4_transform.
#[repr(C)]
struct Md4Ctx {
    hash: [u32; 4],
    block: [u8; MD4_BLOCK_SIZE],
    byte_count: u64,
}

// lshift (crypto/md4.c:42-46): 32-bit rotate left.
fn md4_lshift(x: u32, s: u32) -> u32 {
    x.rotate_left(s)
}

// F, G, H (crypto/md4.c:48-61).
fn md4_f(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (!x & z)
}

fn md4_g(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (x & z) | (y & z)
}

fn md4_h(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

// md4_transform (crypto/md4.c:67-131); the round constants follow ROUND1,
// ROUND2, ROUND3 (crypto/md4.c:63-65). word[k] carries in[k], byte-swapped
// from little-endian by md4_transform_helper on the C side.
fn md4_transform(hash: &mut [u32; 4], block: &[u8; MD4_BLOCK_SIZE]) {
    let mut words = [0u32; 16];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    let mut a = hash[0];
    let mut b = hash[1];
    let mut c = hash[2];
    let mut d = hash[3];

    // Round 1 (crypto/md4.c:76-91).
    a = md4_lshift(a.wrapping_add(md4_f(b, c, d).wrapping_add(words[0])), 3);
    d = md4_lshift(d.wrapping_add(md4_f(a, b, c).wrapping_add(words[1])), 7);
    c = md4_lshift(c.wrapping_add(md4_f(d, a, b).wrapping_add(words[2])), 11);
    b = md4_lshift(b.wrapping_add(md4_f(c, d, a).wrapping_add(words[3])), 19);
    a = md4_lshift(a.wrapping_add(md4_f(b, c, d).wrapping_add(words[4])), 3);
    d = md4_lshift(d.wrapping_add(md4_f(a, b, c).wrapping_add(words[5])), 7);
    c = md4_lshift(c.wrapping_add(md4_f(d, a, b).wrapping_add(words[6])), 11);
    b = md4_lshift(b.wrapping_add(md4_f(c, d, a).wrapping_add(words[7])), 19);
    a = md4_lshift(a.wrapping_add(md4_f(b, c, d).wrapping_add(words[8])), 3);
    d = md4_lshift(d.wrapping_add(md4_f(a, b, c).wrapping_add(words[9])), 7);
    c = md4_lshift(c.wrapping_add(md4_f(d, a, b).wrapping_add(words[10])), 11);
    b = md4_lshift(b.wrapping_add(md4_f(c, d, a).wrapping_add(words[11])), 19);
    a = md4_lshift(a.wrapping_add(md4_f(b, c, d).wrapping_add(words[12])), 3);
    d = md4_lshift(d.wrapping_add(md4_f(a, b, c).wrapping_add(words[13])), 7);
    c = md4_lshift(c.wrapping_add(md4_f(d, a, b).wrapping_add(words[14])), 11);
    b = md4_lshift(b.wrapping_add(md4_f(c, d, a).wrapping_add(words[15])), 19);

    // Round 2 (crypto/md4.c:93-108), 0x5A827999 (ROUND2, crypto/md4.c:64).
    a = md4_lshift(
        a.wrapping_add(
            md4_g(b, c, d)
                .wrapping_add(words[0])
                .wrapping_add(0x5A827999),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_g(a, b, c)
                .wrapping_add(words[4])
                .wrapping_add(0x5A827999),
        ),
        5,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_g(d, a, b)
                .wrapping_add(words[8])
                .wrapping_add(0x5A827999),
        ),
        9,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_g(c, d, a)
                .wrapping_add(words[12])
                .wrapping_add(0x5A827999),
        ),
        13,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_g(b, c, d)
                .wrapping_add(words[1])
                .wrapping_add(0x5A827999),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_g(a, b, c)
                .wrapping_add(words[5])
                .wrapping_add(0x5A827999),
        ),
        5,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_g(d, a, b)
                .wrapping_add(words[9])
                .wrapping_add(0x5A827999),
        ),
        9,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_g(c, d, a)
                .wrapping_add(words[13])
                .wrapping_add(0x5A827999),
        ),
        13,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_g(b, c, d)
                .wrapping_add(words[2])
                .wrapping_add(0x5A827999),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_g(a, b, c)
                .wrapping_add(words[6])
                .wrapping_add(0x5A827999),
        ),
        5,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_g(d, a, b)
                .wrapping_add(words[10])
                .wrapping_add(0x5A827999),
        ),
        9,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_g(c, d, a)
                .wrapping_add(words[14])
                .wrapping_add(0x5A827999),
        ),
        13,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_g(b, c, d)
                .wrapping_add(words[3])
                .wrapping_add(0x5A827999),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_g(a, b, c)
                .wrapping_add(words[7])
                .wrapping_add(0x5A827999),
        ),
        5,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_g(d, a, b)
                .wrapping_add(words[11])
                .wrapping_add(0x5A827999),
        ),
        9,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_g(c, d, a)
                .wrapping_add(words[15])
                .wrapping_add(0x5A827999),
        ),
        13,
    );

    // Round 3 (crypto/md4.c:110-125), 0x6ED9EBA1 (ROUND3, crypto/md4.c:65).
    a = md4_lshift(
        a.wrapping_add(
            md4_h(b, c, d)
                .wrapping_add(words[0])
                .wrapping_add(0x6ED9EBA1),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_h(a, b, c)
                .wrapping_add(words[8])
                .wrapping_add(0x6ED9EBA1),
        ),
        9,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_h(d, a, b)
                .wrapping_add(words[4])
                .wrapping_add(0x6ED9EBA1),
        ),
        11,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_h(c, d, a)
                .wrapping_add(words[12])
                .wrapping_add(0x6ED9EBA1),
        ),
        15,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_h(b, c, d)
                .wrapping_add(words[2])
                .wrapping_add(0x6ED9EBA1),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_h(a, b, c)
                .wrapping_add(words[10])
                .wrapping_add(0x6ED9EBA1),
        ),
        9,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_h(d, a, b)
                .wrapping_add(words[6])
                .wrapping_add(0x6ED9EBA1),
        ),
        11,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_h(c, d, a)
                .wrapping_add(words[14])
                .wrapping_add(0x6ED9EBA1),
        ),
        15,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_h(b, c, d)
                .wrapping_add(words[1])
                .wrapping_add(0x6ED9EBA1),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_h(a, b, c)
                .wrapping_add(words[9])
                .wrapping_add(0x6ED9EBA1),
        ),
        9,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_h(d, a, b)
                .wrapping_add(words[5])
                .wrapping_add(0x6ED9EBA1),
        ),
        11,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_h(c, d, a)
                .wrapping_add(words[13])
                .wrapping_add(0x6ED9EBA1),
        ),
        15,
    );
    a = md4_lshift(
        a.wrapping_add(
            md4_h(b, c, d)
                .wrapping_add(words[3])
                .wrapping_add(0x6ED9EBA1),
        ),
        3,
    );
    d = md4_lshift(
        d.wrapping_add(
            md4_h(a, b, c)
                .wrapping_add(words[11])
                .wrapping_add(0x6ED9EBA1),
        ),
        9,
    );
    c = md4_lshift(
        c.wrapping_add(
            md4_h(d, a, b)
                .wrapping_add(words[7])
                .wrapping_add(0x6ED9EBA1),
        ),
        11,
    );
    b = md4_lshift(
        b.wrapping_add(
            md4_h(c, d, a)
                .wrapping_add(words[15])
                .wrapping_add(0x6ED9EBA1),
        ),
        15,
    );

    // hash[0..3] += a..d (crypto/md4.c:127-130).
    hash[0] = hash[0].wrapping_add(a);
    hash[1] = hash[1].wrapping_add(b);
    hash[2] = hash[2].wrapping_add(c);
    hash[3] = hash[3].wrapping_add(d);
}

unsafe extern "C" fn md4_init(desc: *mut bindings::shash_desc) -> c_int {
    // SAFETY: desc is owned by this operation; the ctx pointer is valid.
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<Md4Ctx>();
    unsafe {
        (*ctx).hash = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
        (*ctx).byte_count = 0;
    }
    0
}

unsafe extern "C" fn md4_update(
    desc: *mut bindings::shash_desc,
    data: *const u8,
    len: c_uint,
) -> c_int {
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<Md4Ctx>();
    // SAFETY: ctx belongs to this operation; data holds len readable bytes.
    let mut data = unsafe { core::slice::from_raw_parts(data, len as usize) };
    unsafe {
        let avail = MD4_BLOCK_SIZE - ((*ctx).byte_count as usize & 0x3f);
        (*ctx).byte_count = (*ctx).byte_count.wrapping_add(len as u64);
        if avail > data.len() {
            (&mut (*ctx).block)[MD4_BLOCK_SIZE - avail..MD4_BLOCK_SIZE - avail + data.len()]
                .copy_from_slice(data);
            return 0;
        }
        (&mut (*ctx).block)[MD4_BLOCK_SIZE - avail..].copy_from_slice(&data[..avail]);
        md4_transform(&mut (*ctx).hash, &(*ctx).block);
        data = &data[avail..];
        while data.len() >= MD4_BLOCK_SIZE {
            (&mut (*ctx).block).copy_from_slice(&data[..MD4_BLOCK_SIZE]);
            md4_transform(&mut (*ctx).hash, &(*ctx).block);
            data = &data[MD4_BLOCK_SIZE..];
        }
        (&mut (*ctx).block)[..data.len()].copy_from_slice(data);
    }
    0
}

unsafe extern "C" fn md4_final(desc: *mut bindings::shash_desc, out: *mut u8) -> c_int {
    let ctx = unsafe { bindings::shash_desc_ctx(desc) }.cast::<Md4Ctx>();
    // SAFETY: ctx belongs to this operation; out holds MD4_DIGEST_SIZE writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(out, MD4_DIGEST_SIZE) };
    unsafe {
        // Byte offset and bit count are the C padding sources
        // (crypto/md4.c:187-203); block[56..64] carries the 64-bit bit count
        // little-endian, matching block[14] and block[15] there.
        let offset = (*ctx).byte_count as usize & 0x3f;
        let mut block = (*ctx).block;
        block[offset] = 0x80;
        if offset >= 56 {
            block[offset + 1..].fill(0);
            md4_transform(&mut (*ctx).hash, &block);
            block = [0u8; MD4_BLOCK_SIZE];
        } else {
            block[offset + 1..56].fill(0);
        }
        block[56..64].copy_from_slice(&(*ctx).byte_count.wrapping_mul(8).to_le_bytes());
        md4_transform(&mut (*ctx).hash, &block);
        for (i, w) in (&(*ctx).hash).iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        // memset(ctx, 0, sizeof(*ctx)) (crypto/md4.c:207).
        (*ctx).hash = [0; 4];
        (*ctx).block = [0; MD4_BLOCK_SIZE];
        (*ctx).byte_count = 0;
    }
    0
}

module! {
    type: Md4Shash,
    name: "md4_shash",
    authors: ["Rust for Linux Contributors"],
    description: "MD4 Message Digest Algorithm (Rust)",
    license: "GPL",
    alias: ["md4", "crypto-md4"],
}

struct Md4Shash(KBox<bindings::shash_alg>);

// SAFETY: the pointee has a stable heap address and never moves after
// registration; the crypto core holds the pointer; only drop unregisters it.
unsafe impl Send for Md4Shash {}
// SAFETY: after registration only the crypto core mutates the alg; drop is the
// sole unregister path.
unsafe impl Sync for Md4Shash {}

impl kernel::Module for Md4Shash {
    fn init(module: &'static ThisModule) -> Result<Self> {
        // SAFETY: zeroing yields a valid shash_alg; every field we use is set below.
        let z = unsafe { core::mem::zeroed::<bindings::shash_alg>() };
        let mut alg = KBox::new(z, GFP_KERNEL)?;
        alg.init = Some(md4_init);
        alg.update = Some(md4_update);
        alg.final_ = Some(md4_final);
        alg.descsize = size_of::<Md4Ctx>() as c_uint;
        // SAFETY: shash_alg_halg returns the common hash part of alg.
        let halg = unsafe { bindings::shash_alg_halg(&mut *alg) };
        unsafe {
            (*halg).digestsize = MD4_DIGEST_SIZE as c_uint;
            (*halg).base.cra_blocksize = MD4_BLOCK_SIZE as c_uint;
            // cra_priority, cra_flags, cra_ctxsize and cra_init stay zeroed:
            // crypto/md4.c:212-224 sets none of them and md4 has no tfm context.
            // module.as_ptr() is NULL when builtin (macros/module.rs:519-522); the
            // crypto core tolerates NULL (crypto/algapi.c:21-26), builtin cannot unload.
            (*halg).base.cra_module = module.as_ptr();
            bindings::shash_set_name(&mut (*halg).base, c"md4".to_bytes_with_nul().as_ptr());
            bindings::shash_set_driver_name(&mut (*halg).base, c"md4-generic".as_ptr().cast());
        }
        // finup/digest stay NULL; the core installs shash_default_finup/digest
        // (crypto/shash.c:450-452); formal impl adds them per RFC-004 section 3.2.
        // SAFETY: the boxed alg has a stable heap address; register and
        // unregister use the same address; drop unregisters before freeing.
        match unsafe { bindings::crypto_register_shash(&mut *alg) } {
            0 => Ok(Self(alg)),
            ret => Err(Error::from_errno(ret)),
        }
    }
}

impl Drop for Md4Shash {
    fn drop(&mut self) {
        // SAFETY: registered by init, still valid at module exit.
        unsafe { bindings::crypto_unregister_shash(&mut *self.0) };
    }
}

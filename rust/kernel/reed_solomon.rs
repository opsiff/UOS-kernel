// SPDX-License-Identifier: GPL-2.0

//! Reed Solomon encoder/decoder library.
//!
//! Counterpart of lib/reed_solomon/reed_solomon.c and of the generic
//! bodies lib/reed_solomon/encode_rs.c and
//! lib/reed_solomon/decode_rs.c, declared in include/linux/rslib.h.
//!
//! # Why the C file stays
//!
//! All seven entry points are EXPORT_SYMBOL_GPL
//! (lib/reed_solomon/reed_solomon.c), so rust/exports.c could carry the
//! exports on its own. What Rust cannot carry is the CONFIG_RUST=n
//! build: the in-tree consumers are not gated on RUST:
//!
//! drivers/md/dm-verity-fec.c        (init_rs_gfp, encode_rs8, decode_rs8)
//! drivers/mtd/nand/raw/cafe_nand.c  (init_rs_non_canonical, encode_rs8, decode_rs8)
//! drivers/mtd/nand/raw/diskonchip.c (init_rs, decode_rs16, rs_modnn)
//! fs/pstore/ram_core.c              (init_rs, encode_rs8, decode_rs8, free_rs)
//!
//! The C file therefore keeps the C ABI and the original implementation
//! under #else, the A2 shape of the project's lib harvest candidates
//! scheme (its section 1). All seven exports are GPL-only, so the end
//! state is whole-file deletion, not the permanent shim lib/sort.c
//! keeps.
//!
//! # Codec registry
//!
//! The codec list head and its mutex stay in C in both configurations:
//! their LIST_HEAD() and DEFINE_MUTEX() initializers have no Rust
//! equivalent. The Rust half reaches the same statics through
//! rs_codec_list() and rs_codec_lock(), declared in
//! rust/bindings/bindings_helper.h, the same shape lib/kunit/bug.c uses
//! for its suppression list.
//!
//! # Layout contract
//!
//! struct rs_codec and struct rs_control are allocated by Rust under
//! CONFIG_RUST=y, but drivers/mtd/nand/raw/diskonchip.c reads
//! rs->codec->{mm,nn,index_of,alpha_to} through include/linux/rslib.h.
//! The Rust half therefore uses bindings::rs_codec and
//! bindings::rs_control verbatim, so both states share one layout
//! definition.
//!
//! # Divergences from C
//!
//! - init_rs_gfp() / init_rs_non_canonical() with symsize > 30: the C
//!   guards shift by symsize, which is undefined behaviour for
//!   symsize >= 31; here the same input reports allocation failure
//!   (NULL) instead.
//! - kmalloc_array()/kmalloc_objs() become a single kmalloc() call with
//!   a checked size multiplication: on overflow it reports failure,
//!   where the C int multiplication wraps (undefined behaviour for the
//!   sizes that overflow).
//! - BUG_ON(pad < 0 || pad >= nn - nroots) in decode_rs() becomes a
//!   panic!(), the established Rust idiom for BUG() in this crate. Both
//!   halt the kernel; only the message text differs.
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is
//! migrated. Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    git grep -nwE 'init_rs(_gfp|_non_canonical)?|free_rs|encode_rs(8|16)|decode_rs(8|16)|rs_modnn' -- '*.c' '*.h'
//!    must show only lib/reed_solomon/, include/linux/rslib.h and pure
//!    comment or doc mentions. Current: the four consumers above plus
//!    lib/reed_solomon/test_rslib.c.
//! 2. The object is no longer built: git grep -n 'reed_solomon' --
//!    lib/Makefile must print nothing (currently line 160).
//! 3. Both files are gone: test ! -e lib/reed_solomon/reed_solomon.c
//!    and test ! -e include/linux/rslib.h must succeed.
//! 4. The transitional _rs names are gone: git grep -n '_rs' --
//!    rust/kernel/reed_solomon.rs lib/reed_solomon/ include/linux/rslib.h
//!    must print nothing, and the transition-symbols.md entries are
//!    removed.
//! 5. Module ABI: if out-of-tree modules still use the symbols, switch
//!    the seven functions to #[export] before deleting the C file so
//!    the GPL-only exports in ksymtab survive the deletion.
//!
//! Suggested order: add safe Rust APIs over slices, migrate the four
//! consumers, migrate lib/reed_solomon/test_rslib.c to the Rust API,
//! then delete the C file, the header and the lib/Makefile entry, and
//! finally rename the _rs entry points.

use core::ffi::c_int;

use crate::bindings;

/// Decoder scratch buffer indices (RS_DECODE_* in
/// lib/reed_solomon/reed_solomon.c).
const RS_DECODE_LAMBDA: usize = 0;
const RS_DECODE_SYN: usize = 1;
const RS_DECODE_B: usize = 2;
const RS_DECODE_T: usize = 3;
const RS_DECODE_OMEGA: usize = 4;
const RS_DECODE_ROOT: usize = 5;
const RS_DECODE_REG: usize = 6;
const RS_DECODE_LOC: usize = 7;
const RS_DECODE_NUM_BUFFERS: usize = 8;

/// rs_modnn() from include/linux/rslib.h, over the Rust-held codec.
///
/// # Safety
///
/// rs must point to an initialized codec.
unsafe fn rs_modnn(rs: *const bindings::rs_codec, x: c_int) -> c_int {
    let mut x = x;
    // SAFETY: rs points to an initialized codec (caller contract).
    while x >= unsafe { (*rs).nn } {
        x -= unsafe { (*rs).nn };
        x = (x >> unsafe { (*rs).mm }) + (x & unsafe { (*rs).nn });
    }
    x
}

/// kmalloc()/kzalloc() spelling used by this module. bindgen exposes
/// only the underlying krealloc_node_align_noprof() entry
/// (include/linux/slab.h), so kmalloc(size, flags) is spelled as
/// krealloc_node_align_noprof(NULL, size, 1, flags, NUMA_NO_NODE), the
/// same expansion C's kmalloc() macro produces, and kzalloc() adds
/// __GFP_ZERO.
///
/// # Safety
///
/// Same contract as C's kmalloc().
unsafe fn rs_kmalloc(size: usize, gfp: bindings::gfp_t, zero: bool) -> *mut u8 {
    let mut flags = gfp;
    if zero {
        // SAFETY: __GFP_ZERO is a plain GFP flag bit.
        flags |= bindings::__GFP_ZERO;
    }
    // SAFETY: mirrors kmalloc(); NULL is a valid objp (fresh
    // allocation), align 1 is what the kmalloc() macro passes.
    unsafe {
        bindings::krealloc_node_align_noprof(
            core::ptr::null(),
            size,
            1,
            flags,
            bindings::NUMA_NO_NODE,
        )
        .cast::<u8>()
    }
}

/// codec_init() from lib/reed_solomon/reed_solomon.c: allocates and
/// initializes one codec and adds it to the registry. The caller holds
/// the registry lock.
///
/// # Safety
///
/// symsize must be in 1..=30 and nroots nonnegative; the caller
/// (init_rs_internal) enforces the same bounds as C.
unsafe fn codec_init(
    symsize: c_int,
    gfpoly: c_int,
    gffunc: Option<unsafe extern "C" fn(c_int) -> c_int>,
    fcr: c_int,
    prim: c_int,
    nroots: c_int,
    gfp: bindings::gfp_t,
) -> *mut bindings::rs_codec {
    // SAFETY: mirrors codec_init() (kzalloc_obj(*rs, gfp)).
    let rs = unsafe { rs_kmalloc(core::mem::size_of::<bindings::rs_codec>(), gfp, true) }
        .cast::<bindings::rs_codec>();
    if rs.is_null() {
        return core::ptr::null_mut();
    }

    // SAFETY: rs is a freshly allocated, zeroed codec; symsize <= 30
    // (caller contract), so 1 << symsize cannot overflow.
    unsafe {
        bindings::INIT_LIST_HEAD(core::ptr::addr_of_mut!((*rs).list));
        (*rs).mm = symsize;
        (*rs).nn = (1 << symsize) - 1;
        (*rs).fcr = fcr;
        (*rs).prim = prim;
        (*rs).nroots = nroots;
        (*rs).gfpoly = gfpoly;
        (*rs).gffunc = gffunc;
    }
    let nn = unsafe { (*rs).nn };

    // C: kmalloc_objs(uint16_t, nn + 1, gfp). The size multiplication is
    // checked here (see the divergence note).
    let alpha_to = unsafe { rs_kmalloc((nn as usize + 1) * 2, gfp, false) }.cast::<u16>();
    if alpha_to.is_null() {
        unsafe { bindings::kfree(rs.cast()) };
        return core::ptr::null_mut();
    }
    let index_of = unsafe { rs_kmalloc((nn as usize + 1) * 2, gfp, false) }.cast::<u16>();
    if index_of.is_null() {
        unsafe {
            bindings::kfree(alpha_to.cast());
            bindings::kfree(rs.cast());
        }
        return core::ptr::null_mut();
    }
    let genpoly = unsafe { rs_kmalloc((nroots as usize + 1) * 2, gfp, false) }.cast::<u16>();
    if genpoly.is_null() {
        unsafe {
            bindings::kfree(index_of.cast());
            bindings::kfree(alpha_to.cast());
            bindings::kfree(rs.cast());
        }
        return core::ptr::null_mut();
    }
    unsafe {
        (*rs).alpha_to = alpha_to;
        (*rs).index_of = index_of;
        (*rs).genpoly = genpoly;
    }

    // SAFETY: the three arrays hold nn + 1, nn + 1 and nroots + 1
    // elements; the code below writes exactly those ranges.
    unsafe {
        // Generate Galois field lookup tables.
        *index_of = nn as u16; /* log(zero) = -inf */
        *alpha_to.add(nn as usize) = 0; /* alpha**-inf = 0 */
        let sr: c_int = if gfpoly != 0 {
            let mut sr: c_int = 1;
            let mut i = 0;
            while i < nn {
                *index_of.add(sr as usize) = i as u16;
                *alpha_to.add(i as usize) = sr as u16;
                sr <<= 1;
                if sr & (1 << symsize) != 0 {
                    sr ^= gfpoly;
                }
                sr &= nn;
                i += 1;
            }
            sr
        } else {
            // SAFETY: init_rs_non_canonical() always passes a generator
            // function; gfpoly == 0 with a NULL one crashes in C too.
            let gffunc = gffunc.expect("reed_solomon: gfpoly=0 requires gffunc");
            let mut sr = gffunc(0);
            let mut i = 0;
            while i < nn {
                *index_of.add(sr as usize) = i as u16;
                *alpha_to.add(i as usize) = sr as u16;
                sr = gffunc(sr);
                i += 1;
            }
            sr
        };
        // If it's not primitive, exit (C compares the promoted uint16_t).
        if sr != *alpha_to as c_int {
            bindings::kfree(genpoly.cast());
            bindings::kfree(index_of.cast());
            bindings::kfree(alpha_to.cast());
            bindings::kfree(rs.cast());
            return core::ptr::null_mut();
        }

        // Find prim-th root of 1, used in decoding.
        let mut iprim: c_int = 1;
        while iprim % prim != 0 {
            iprim += nn;
        }
        // prim-th root of 1, index form
        (*rs).iprim = iprim / prim;

        // Form RS code generator polynomial from its roots.
        *genpoly = 1;
        let mut root = fcr * prim;
        let mut i = 0;
        while i < nroots {
            *genpoly.add(i as usize + 1) = 1;
            // Multiply genpoly[] by @**(root + x).
            let mut j = i;
            while j > 0 {
                let g = *genpoly.add(j as usize);
                if g != 0 {
                    // genpoly[j] = genpoly[j-1] ^
                    //     alpha_to[rs_modnn(rs, index_of[genpoly[j]] + root)]
                    let idx = *index_of.add(g as usize) as c_int;
                    *genpoly.add(j as usize) = *genpoly.add(j as usize - 1)
                        ^ *alpha_to.add(rs_modnn(rs, idx + root) as usize);
                } else {
                    *genpoly.add(j as usize) = *genpoly.add(j as usize - 1);
                }
                j -= 1;
            }
            // genpoly[0] can never be zero
            let g = *genpoly;
            let idx = *index_of.add(g as usize) as c_int;
            *genpoly = *alpha_to.add(rs_modnn(rs, idx + root) as usize);
            root += prim;
            i += 1;
        }
        // convert genpoly[] to index form for quicker encoding
        let mut i = 0;
        while i <= nroots {
            let g = *genpoly.add(i as usize);
            *genpoly.add(i as usize) = *index_of.add(g as usize);
            i += 1;
        }

        (*rs).users = 1;
        // The registry lock is held by init_rs_internal().
        bindings::list_add(
            core::ptr::addr_of_mut!((*rs).list),
            bindings::rs_codec_list(),
        );
    }
    rs
}

/// init_rs_internal() from lib/reed_solomon/reed_solomon.c.
unsafe fn init_rs_internal(
    symsize: c_int,
    gfpoly: c_int,
    gffunc: Option<unsafe extern "C" fn(c_int) -> c_int>,
    fcr: c_int,
    prim: c_int,
    nroots: c_int,
    gfp: bindings::gfp_t,
) -> *mut bindings::rs_control {
    // Sanity checks (C: init_rs_internal). symsize > 30 is undefined
    // behaviour in C (1 << symsize overflows); defined here as failure.
    if symsize < 1 || symsize > 30 {
        return core::ptr::null_mut();
    }
    if fcr < 0 || fcr >= (1 << symsize) {
        return core::ptr::null_mut();
    }
    if prim <= 0 || prim >= (1 << symsize) {
        return core::ptr::null_mut();
    }
    if nroots < 0 || nroots >= (1 << symsize) {
        return core::ptr::null_mut();
    }

    // C: sizeof(uint16_t) * RS_DECODE_NUM_BUFFERS * (nroots + 1) in plain
    // int. Checked here; overflow reports failure instead of wrapping.
    let bsize = match 2usize
        .checked_mul(RS_DECODE_NUM_BUFFERS)
        .and_then(|v| v.checked_mul((nroots + 1) as usize))
    {
        Some(v) => v,
        None => return core::ptr::null_mut(),
    };
    let total = core::mem::size_of::<bindings::rs_control>() + bsize;

    // SAFETY: mirrors init_rs_internal() (kzalloc(sizeof(*rs) + bsize)).
    let rs = unsafe { rs_kmalloc(total, gfp, true) }.cast::<bindings::rs_control>();
    if rs.is_null() {
        return core::ptr::null_mut();
    }

    // SAFETY: rs_codec_lock()/rs_codec_list() return the registry statics
    // kept in lib/reed_solomon/reed_solomon.c; the mutex serializes all
    // registry access exactly like C.
    unsafe {
        bindings::mutex_lock(bindings::rs_codec_lock());
    }

    // Walk through the list and look for a matching entry.
    let head = unsafe { bindings::rs_codec_list() };
    let mut tmp = unsafe { (*head).next };
    let mut found: *mut bindings::rs_codec = core::ptr::null_mut();
    while tmp != head {
        // SAFETY: every element of codec_list is a codec allocated by
        // codec_init(); the lock is held.
        let cd = unsafe { crate::container_of!(tmp, bindings::rs_codec, list) };
        let cd_ref = unsafe { &*cd };
        if symsize == cd_ref.mm
            && gfpoly == cd_ref.gfpoly
            // C compares the gffunc pointer the same way; the lint fires
            // because identical functions may merge, which is irrelevant
            // here and in C.
            && gffunc.map(|f| f as usize) == cd_ref.gffunc.map(|f| f as usize)
            && fcr == cd_ref.fcr
            && prim == cd_ref.prim
            && nroots == cd_ref.nroots
        {
            found = cd;
            break;
        }
        tmp = unsafe { (*tmp).next };
    }

    if !found.is_null() {
        // We have a matching one already.
        // SAFETY: the lock is held; found is a registered codec.
        unsafe {
            (*found).users += 1;
            (*rs).codec = found;
        }
        unsafe { bindings::mutex_unlock(bindings::rs_codec_lock()) };
        return rs;
    }

    // Create a new one. The lock stays held across codec_init(), like C.
    // SAFETY: the lock is held; the registry access inside is serialized.
    let codec = unsafe { codec_init(symsize, gfpoly, gffunc, fcr, prim, nroots, gfp) };
    if codec.is_null() {
        // SAFETY: rs is the control allocated above, still unregistered.
        unsafe { bindings::kfree(rs.cast()) };
        unsafe { bindings::mutex_unlock(bindings::rs_codec_lock()) };
        return core::ptr::null_mut();
    }
    // SAFETY: rs is the control allocated above.
    unsafe { (*rs).codec = codec };
    unsafe { bindings::mutex_unlock(bindings::rs_codec_lock()) };
    rs
}

/// init_rs_gfp(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn init_rs_gfp_rs(
    symsize: c_int,
    gfpoly: c_int,
    fcr: c_int,
    prim: c_int,
    nroots: c_int,
    gfp: bindings::gfp_t,
) -> *mut bindings::rs_control {
    // SAFETY: the sanity checks in init_rs_internal() match the C
    // init_rs_gfp() path (gffunc == NULL).
    unsafe { init_rs_internal(symsize, gfpoly, None, fcr, prim, nroots, gfp) }
}

/// init_rs_non_canonical(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn init_rs_non_canonical_rs(
    symsize: c_int,
    gffunc: Option<unsafe extern "C" fn(c_int) -> c_int>,
    fcr: c_int,
    prim: c_int,
    nroots: c_int,
) -> *mut bindings::rs_control {
    // SAFETY: mirrors C (gfpoly == 0, GFP_KERNEL).
    unsafe { init_rs_internal(symsize, 0, gffunc, fcr, prim, nroots, bindings::GFP_KERNEL) }
}

/// free_rs(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// rs must be a control returned by init_rs_gfp_rs() /
/// init_rs_non_canonical_rs() and not yet freed, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn free_rs_rs(rs: *mut bindings::rs_control) {
    if rs.is_null() {
        return;
    }
    // SAFETY: rs is a live control (caller contract).
    let cd = unsafe { (*rs).codec };

    // SAFETY: mirrors free_rs(); the registry mutex serializes the
    // users count and the list.
    unsafe {
        bindings::mutex_lock(bindings::rs_codec_lock());
        let users = (*cd).users - 1;
        (*cd).users = users;
        if users == 0 {
            bindings::list_del(core::ptr::addr_of_mut!((*cd).list));
            bindings::kfree((*cd).alpha_to.cast());
            bindings::kfree((*cd).index_of.cast());
            bindings::kfree((*cd).genpoly.cast());
            bindings::kfree(cd.cast());
        }
        bindings::mutex_unlock(bindings::rs_codec_lock());
        bindings::kfree(rs.cast());
    }
}

/// The data element width of the generic bodies (C includes encode_rs.c
/// and decode_rs.c once per width with uint8_t * / uint16_t *).
trait RsData: Copy {
    /// ((uint16_t) data[i]), the only width-dependent read.
    ///
    /// # Safety
    ///
    /// data must point to at least i + 1 readable elements.
    unsafe fn load(data: *const Self, i: usize) -> u16;

    /// data[i] ^= value, truncated to the element width like C.
    ///
    /// # Safety
    ///
    /// data must point to at least i + 1 writable elements.
    unsafe fn xor_assign(data: *mut Self, i: usize, value: u16);
}

impl RsData for u8 {
    unsafe fn load(data: *const Self, i: usize) -> u16 {
        // SAFETY: caller contract.
        unsafe { *data.add(i) as u16 }
    }

    unsafe fn xor_assign(data: *mut Self, i: usize, value: u16) {
        // SAFETY: caller contract; the C side assigns a uint16_t into a
        // uint8_t element the same truncating way.
        unsafe { *data.add(i) ^= value as u8 }
    }
}

impl RsData for u16 {
    unsafe fn load(data: *const Self, i: usize) -> u16 {
        // SAFETY: caller contract.
        unsafe { *data.add(i) }
    }

    unsafe fn xor_assign(data: *mut Self, i: usize, value: u16) {
        // SAFETY: caller contract.
        unsafe { *data.add(i) ^= value }
    }
}

/// encode_rs() generic body (lib/reed_solomon/encode_rs.c).
///
/// # Safety
///
/// rsc must be a live control; data must hold len readable and par
/// nroots writable elements.
unsafe fn encode<T: RsData>(
    rsc: *mut bindings::rs_control,
    data: *mut T,
    len: c_int,
    par: *mut u16,
    invmsk: u16,
) -> c_int {
    // SAFETY: rsc is a live control (caller contract).
    let codec = unsafe { (*rsc).codec };
    let nn = unsafe { (*codec).nn };
    let nroots = unsafe { (*codec).nroots };
    let alpha_to = unsafe { (*codec).alpha_to };
    let index_of = unsafe { (*codec).index_of };
    let genpoly = unsafe { (*codec).genpoly };
    let msk = nn as u16;

    // Check length parameter for validity.
    let pad = nn - nroots - len;
    if pad < 0 || pad >= nn {
        return crate::error::code::ERANGE.to_errno();
    }

    // SAFETY: the index arithmetic below mirrors encode_rs.c: data holds
    // len elements, par nroots elements, index_of holds values <= nn,
    // rs_modnn() returns a value in 0..nn.
    unsafe {
        let mut i = 0;
        while i < len {
            // fb = index_of[((data[i] ^ invmsk) & msk) ^ par[0]]
            let d = T::load(data, i as usize);
            let fb = *index_of.add((((d ^ invmsk) & msk) ^ *par) as usize);
            // feedback term is non-zero
            if (fb as c_int) != nn {
                let mut j = 1;
                while j < nroots {
                    // par[j] ^= alpha_to[rs_modnn(rs, fb + genpoly[nroots - j])]
                    let g = *genpoly.add((nroots - j) as usize);
                    let a = *alpha_to.add(rs_modnn(codec, fb as c_int + g as c_int) as usize);
                    *par.add(j as usize) ^= a;
                    j += 1;
                }
            }
            // Shift.
            core::ptr::copy(par.add(1), par, (nroots - 1) as usize);
            if (fb as c_int) != nn {
                let g = *genpoly;
                let a = *alpha_to.add(rs_modnn(codec, fb as c_int + g as c_int) as usize);
                *par.add((nroots - 1) as usize) = a;
            } else {
                *par.add((nroots - 1) as usize) = 0;
            }
            i += 1;
        }
    }
    0
}

/// decode_rs() after the decode: label (lib/reed_solomon/decode_rs.c).
/// s holds the syndrome in index form; the buffers are the control
/// scratch arrays.
///
/// # Safety
///
/// See decode: the buffers, data, par, s, eras_pos and corr slices must
/// hold the sizes C's decode_rs() requires.
#[allow(clippy::too_many_arguments)]
unsafe fn decode_core<T: RsData>(
    codec: *mut bindings::rs_codec,
    nn: c_int,
    nroots: c_int,
    fcr: c_int,
    prim: c_int,
    iprim: c_int,
    alpha_to: *mut u16,
    index_of: *mut u16,
    lambda: *mut u16,
    b: *mut u16,
    t: *mut u16,
    omega: *mut u16,
    root: *mut u16,
    reg: *mut u16,
    loc: *mut u16,
    data: *mut T,
    par: *mut u16,
    len: c_int,
    pad: c_int,
    s: *mut u16,
    no_eras: c_int,
    eras_pos: *mut c_int,
    corr: *mut u16,
) -> c_int {
    let mut deg_lambda: c_int;
    let mut el: c_int;
    let deg_omega: c_int;
    let mut count: c_int;
    let mut num_corrected: c_int;

    // SAFETY: all pointer arithmetic below mirrors decode_rs.c, whose
    // buffer sizes (nroots + 1 each) the control allocation provides.
    unsafe {
        // decode:
        core::ptr::write_bytes(lambda.add(1), 0, nroots as usize);
        *lambda = 1;

        if no_eras > 0 {
            // Init lambda to be the erasure locator polynomial.
            *lambda.add(1) =
                *alpha_to.add(rs_modnn(codec, prim * (nn - 1 - (*eras_pos + pad))) as usize);
            let mut i = 1;
            while i < no_eras {
                let u = rs_modnn(codec, prim * (nn - 1 - (*eras_pos.add(i as usize) + pad)));
                let mut j = i + 1;
                while j > 0 {
                    let tmp = *index_of.add(*lambda.add(j as usize - 1) as usize);
                    if (tmp as c_int) != nn {
                        // lambda[j] ^= alpha_to[rs_modnn(rs, u + tmp)]
                        let a = *alpha_to.add(rs_modnn(codec, u + tmp as c_int) as usize);
                        *lambda.add(j as usize) ^= a;
                    }
                    j -= 1;
                }
                i += 1;
            }
        }

        let mut i = 0;
        while i < nroots + 1 {
            *b.add(i as usize) = *index_of.add(*lambda.add(i as usize) as usize);
            i += 1;
        }

        // Begin Berlekamp-Massey algorithm to determine error+erasure
        // locator polynomial.
        let mut r = no_eras;
        el = no_eras;
        while {
            r += 1;
            r <= nroots
        } {
            // Compute discrepancy at the r-th step in poly-form.
            let mut discr_r: u16 = 0;
            let mut i = 0;
            while i < r {
                let li = *lambda.add(i as usize);
                let si = *s.add(r as usize - i as usize - 1);
                if li != 0 && (si as c_int) != nn {
                    // discr_r ^= alpha_to[rs_modnn(rs,
                    //     index_of[lambda[i]] + s[r - i - 1])]
                    let idx = *index_of.add(li as usize) as c_int;
                    discr_r ^= *alpha_to.add(rs_modnn(codec, idx + si as c_int) as usize);
                }
                i += 1;
            }
            discr_r = *index_of.add(discr_r as usize); // Index form
            if (discr_r as c_int) == nn {
                // 2 lines below: B(x) <-- x*B(x)
                core::ptr::copy(b, b.add(1), nroots as usize);
                *b = nn as u16;
            } else {
                // 7 lines below: T(x) <-- lambda(x)-discr_r*x*b(x)
                *t = *lambda;
                let mut i = 0;
                while i < nroots {
                    let bi = *b.add(i as usize);
                    if (bi as c_int) != nn {
                        // t[i + 1] = lambda[i + 1] ^
                        //     alpha_to[rs_modnn(rs, discr_r + b[i])]
                        let a =
                            *alpha_to.add(rs_modnn(codec, discr_r as c_int + bi as c_int) as usize);
                        *t.add(i as usize + 1) = *lambda.add(i as usize + 1) ^ a;
                    } else {
                        *t.add(i as usize + 1) = *lambda.add(i as usize + 1);
                    }
                    i += 1;
                }
                if 2 * el <= r + no_eras - 1 {
                    el = r + no_eras - el;
                    // 2 lines below: B(x) <-- inv(discr_r) * lambda(x)
                    let mut i = 0;
                    while i <= nroots {
                        let li = *lambda.add(i as usize);
                        *b.add(i as usize) = if li == 0 {
                            nn as u16
                        } else {
                            // rs_modnn(rs, index_of[lambda[i]] - discr_r + nn)
                            let idx = *index_of.add(li as usize) as c_int;
                            rs_modnn(codec, idx - discr_r as c_int + nn) as u16
                        };
                        i += 1;
                    }
                } else {
                    // 2 lines below: B(x) <-- x*B(x)
                    core::ptr::copy(b, b.add(1), nroots as usize);
                    *b = nn as u16;
                }
                core::ptr::copy_nonoverlapping(t, lambda, (nroots + 1) as usize);
            }
        }

        // Convert lambda to index form and compute deg(lambda(x)).
        deg_lambda = 0;
        let mut i = 0;
        while i < nroots + 1 {
            let li = *lambda.add(i as usize);
            *lambda.add(i as usize) = *index_of.add(li as usize);
            if (*lambda.add(i as usize) as c_int) != nn {
                deg_lambda = i as c_int;
            }
            i += 1;
        }

        if deg_lambda == 0 {
            // deg(lambda) is zero even though the syndrome is non-zero
            // => uncorrectable error detected.
            return crate::error::code::EBADMSG.to_errno();
        }

        // Find roots of error+erasure locator polynomial by Chien search.
        core::ptr::copy_nonoverlapping(lambda.add(1), reg.add(1), nroots as usize);
        count = 0; // Number of roots of lambda(x)
        let mut i = 1;
        let mut k = iprim - 1;
        while i <= nn {
            let mut q: u16 = 1; // lambda[0] is always 0
            let mut j = deg_lambda;
            while j > 0 {
                let rj = *reg.add(j as usize);
                if (rj as c_int) != nn {
                    // reg[j] = rs_modnn(rs, reg[j] + j); q ^= alpha_to[reg[j]]
                    let v = rs_modnn(codec, rj as c_int + j) as u16;
                    *reg.add(j as usize) = v;
                    q ^= *alpha_to.add(v as usize);
                }
                j -= 1;
            }
            if q == 0 {
                if k < pad {
                    // Impossible error location. Uncorrectable error.
                    return crate::error::code::EBADMSG.to_errno();
                }
                // store root (index-form) and error location number
                *root.add(count as usize) = i as u16;
                *loc.add(count as usize) = k as u16;
                // If we've already found max possible roots, abort the
                // search to save time.
                count += 1;
                if count == deg_lambda {
                    break;
                }
            }
            i += 1;
            k = rs_modnn(codec, k + iprim);
        }
        if deg_lambda != count {
            // deg(lambda) unequal to number of roots => uncorrectable
            // error detected.
            return crate::error::code::EBADMSG.to_errno();
        }

        // Compute err+eras evaluator poly omega(x) = s(x)*lambda(x)
        // (modulo x**nroots) in index form. Also find deg(omega).
        deg_omega = deg_lambda - 1;
        let mut i = 0;
        while i <= deg_omega {
            let mut tmp: u16 = 0;
            let mut j = i;
            loop {
                let si = *s.add((i - j) as usize);
                let lj = *lambda.add(j as usize);
                if (si as c_int) != nn && (lj as c_int) != nn {
                    // tmp ^= alpha_to[rs_modnn(rs, s[i - j] + lambda[j])]
                    tmp ^= *alpha_to.add(rs_modnn(codec, si as c_int + lj as c_int) as usize);
                }
                if j == 0 {
                    break;
                }
                j -= 1;
            }
            *omega.add(i as usize) = *index_of.add(tmp as usize);
            i += 1;
        }

        // Compute error values in poly-form. num1 = omega(inv(X(l))),
        // num2 = inv(X(l))**(fcr-1) and den = lambda_pr(inv(X(l))) all in
        // poly-form. The buffer for b is reused for the correction
        // pattern.
        num_corrected = 0;
        let mut j = count - 1;
        while j >= 0 {
            let mut num1: u16 = 0;
            let mut i = deg_omega;
            while i >= 0 {
                let oi = *omega.add(i as usize);
                if (oi as c_int) != nn {
                    // num1 ^= alpha_to[rs_modnn(rs, omega[i] + i * root[j])]
                    let rj = *root.add(j as usize) as c_int;
                    num1 ^= *alpha_to.add(rs_modnn(codec, oi as c_int + i * rj) as usize);
                }
                i -= 1;
            }

            if num1 == 0 {
                // Nothing to correct at this position.
                *b.add(j as usize) = 0;
                j -= 1;
                continue;
            }

            let rj = *root.add(j as usize) as c_int;
            // num2 = alpha_to[rs_modnn(rs, root[j] * (fcr - 1) + nn)]
            let num2 = *alpha_to.add(rs_modnn(codec, rj * (fcr - 1) + nn) as usize);
            let mut den: u16 = 0;

            // lambda[i+1] for i even is the formal derivative lambda_pr
            // of lambda[i].
            let mut i = (deg_lambda.min(nroots - 1)) & !1;
            loop {
                let li = *lambda.add(i as usize + 1);
                if (li as c_int) != nn {
                    // den ^= alpha_to[rs_modnn(rs, lambda[i + 1] + i * root[j])]
                    den ^= *alpha_to.add(rs_modnn(codec, li as c_int + i * rj) as usize);
                }
                if i == 0 {
                    break;
                }
                i -= 2;
            }

            // b[j] = alpha_to[rs_modnn(rs, index_of[num1] +
            //     index_of[num2] + nn - index_of[den])]
            let idx =
                *index_of.add(num1 as usize) as c_int + *index_of.add(num2 as usize) as c_int + nn
                    - *index_of.add(den as usize) as c_int;
            *b.add(j as usize) = *alpha_to.add(rs_modnn(codec, idx) as usize);
            num_corrected += 1;
            j -= 1;
        }

        // We compute the syndrome of the 'error' and check that it matches
        // the syndrome of the received word.
        let mut i = 0;
        while i < nroots {
            let mut tmp: u16 = 0;
            let mut j = 0;
            while j < count {
                let bj = *b.add(j as usize);
                if bj == 0 {
                    j += 1;
                    continue;
                }
                // k = (fcr + i) * prim * (nn-loc[j]-1)
                let k = (fcr + i) * prim * (nn - *loc.add(j as usize) as c_int - 1);
                let idx = *index_of.add(bj as usize) as c_int;
                tmp ^= *alpha_to.add(rs_modnn(codec, idx + k) as usize);
                j += 1;
            }

            if tmp != *alpha_to.add(*s.add(i as usize) as usize) {
                return crate::error::code::EBADMSG.to_errno();
            }
            i += 1;
        }

        // Store the error correction pattern, if a correction buffer is
        // available.
        if !corr.is_null() && !eras_pos.is_null() {
            let mut j = 0;
            let mut i = 0;
            while i < count {
                let bi = *b.add(i as usize);
                if bi != 0 {
                    *corr.add(j as usize) = bi;
                    // eras_pos[j++] = loc[i] - pad
                    *eras_pos.add(j as usize) = *loc.add(i as usize) as c_int - pad;
                    j += 1;
                }
                i += 1;
            }
        } else if !data.is_null() && !par.is_null() {
            // Apply error to data and parity.
            let mut i = 0;
            while i < count {
                let loc_i = *loc.add(i as usize) as c_int;
                let bi = *b.add(i as usize);
                if loc_i < nn - nroots {
                    T::xor_assign(data, (loc_i - pad) as usize, bi);
                } else {
                    *par.add((loc_i - pad - len) as usize) ^= bi;
                }
                i += 1;
            }
        }
    }

    num_corrected
}

/// decode_rs() generic body (lib/reed_solomon/decode_rs.c).
///
/// # Safety
///
/// rsc must be a live control; the data, par, s, eras_pos and corr
/// slices must hold the sizes C's decode_rs() requires.
#[allow(clippy::too_many_arguments)]
unsafe fn decode<T: RsData>(
    rsc: *mut bindings::rs_control,
    data: *mut T,
    par: *mut u16,
    len: c_int,
    s: *mut u16,
    no_eras: c_int,
    eras_pos: *mut c_int,
    invmsk: u16,
    corr: *mut u16,
) -> c_int {
    // SAFETY: rsc is a live control (caller contract).
    let codec = unsafe { (*rsc).codec };
    let nn = unsafe { (*codec).nn };
    let nroots = unsafe { (*codec).nroots };
    let fcr = unsafe { (*codec).fcr };
    let prim = unsafe { (*codec).prim };
    let iprim = unsafe { (*codec).iprim };
    let alpha_to = unsafe { (*codec).alpha_to };
    let index_of = unsafe { (*codec).index_of };
    let msk = nn as u16;

    // The decoder buffers are in the rs control struct. They are arrays
    // sized [nroots + 1].
    // SAFETY: the control carries RS_DECODE_NUM_BUFFERS * (nroots + 1)
    // uint16_t right after the header (see init_rs_internal()).
    let (lambda, syn, b, t, omega, root, reg, loc) = unsafe {
        let buffers = rsc
            .cast::<u8>()
            .add(core::mem::size_of::<bindings::rs_control>())
            .cast::<u16>();
        let n1 = (nroots + 1) as usize;
        (
            buffers.add(RS_DECODE_LAMBDA * n1),
            buffers.add(RS_DECODE_SYN * n1),
            buffers.add(RS_DECODE_B * n1),
            buffers.add(RS_DECODE_T * n1),
            buffers.add(RS_DECODE_OMEGA * n1),
            buffers.add(RS_DECODE_ROOT * n1),
            buffers.add(RS_DECODE_REG * n1),
            buffers.add(RS_DECODE_LOC * n1),
        )
    };

    // Check length parameter for validity.
    let pad = nn - nroots - len;
    if pad < 0 || pad >= nn - nroots {
        // C: BUG_ON(pad < 0 || pad >= nn - nroots). See the divergence
        // note in the module docs.
        panic!("reed_solomon: invalid pad in decode_rs()");
    }

    // Does the caller provide the syndrome?
    if !s.is_null() {
        let mut i = 0;
        while i < nroots {
            // The syndrome is in index form, so nn represents zero.
            // SAFETY: s holds nroots elements (caller contract).
            if unsafe { *s.add(i as usize) } as c_int != nn {
                // SAFETY: s is already in index form; the buffers and
                // slices match the C goto decode jump.
                return unsafe {
                    decode_core::<T>(
                        codec, nn, nroots, fcr, prim, iprim, alpha_to, index_of, lambda, b, t,
                        omega, root, reg, loc, data, par, len, pad, s, no_eras, eras_pos, corr,
                    )
                };
            }
            i += 1;
        }
        // syndrome is zero, no errors to correct
        return 0;
    }

    // SAFETY: form the syndromes; i.e., evaluate data(x) at roots of
    // g(x). Mirrors decode_rs.c index for index.
    unsafe {
        let mut i = 0;
        while i < nroots {
            *syn.add(i as usize) = (T::load(data, 0) ^ invmsk) & msk;
            i += 1;
        }

        let mut j = 1;
        while j < len {
            let mut i = 0;
            while i < nroots {
                let term = (T::load(data, j as usize) ^ invmsk) & msk;
                let si = *syn.add(i as usize);
                if si == 0 {
                    *syn.add(i as usize) = term;
                } else {
                    // syn[i] ^= alpha_to[rs_modnn(rs,
                    //     index_of[syn[i]] + (fcr + i) * prim)]
                    let idx = *index_of.add(si as usize) as c_int;
                    *syn.add(i as usize) =
                        term ^ *alpha_to.add(rs_modnn(codec, idx + (fcr + i) * prim) as usize);
                }
                i += 1;
            }
            j += 1;
        }

        let mut j = 0;
        while j < nroots {
            let mut i = 0;
            while i < nroots {
                let term = (*par.add(j as usize)) & msk;
                let si = *syn.add(i as usize);
                if si == 0 {
                    *syn.add(i as usize) = term;
                } else {
                    let idx = *index_of.add(si as usize) as c_int;
                    *syn.add(i as usize) =
                        term ^ *alpha_to.add(rs_modnn(codec, idx + (fcr + i) * prim) as usize);
                }
                i += 1;
            }
            j += 1;
        }

        // Convert syndromes to index form, checking for nonzero
        // condition.
        let mut syn_error: u16 = 0;
        let mut i = 0;
        while i < nroots {
            let si = *syn.add(i as usize);
            syn_error |= si;
            *syn.add(i as usize) = *index_of.add(si as usize);
            i += 1;
        }

        if syn_error == 0 {
            // if syndrome is zero, data[] is a codeword and there are no
            // errors to correct. So return data[] unmodified.
            return 0;
        }

        decode_core::<T>(
            codec, nn, nroots, fcr, prim, iprim, alpha_to, index_of, lambda, b, t, omega, root,
            reg, loc, data, par, len, pad, syn, no_eras, eras_pos, corr,
        )
    }
}

/// encode_rs8(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[cfg(CONFIG_REED_SOLOMON_ENC8 = "y")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn encode_rs8_rs(
    rsc: *mut bindings::rs_control,
    data: *mut u8,
    len: c_int,
    par: *mut u16,
    invmsk: u16,
) -> c_int {
    // SAFETY: the contract of encode() matches encode_rs8().
    unsafe { encode::<u8>(rsc, data, len, par, invmsk) }
}

/// decode_rs8(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[cfg(CONFIG_REED_SOLOMON_DEC8 = "y")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn decode_rs8_rs(
    rsc: *mut bindings::rs_control,
    data: *mut u8,
    par: *mut u16,
    len: c_int,
    s: *mut u16,
    no_eras: c_int,
    eras_pos: *mut c_int,
    invmsk: u16,
    corr: *mut u16,
) -> c_int {
    // SAFETY: the contract of decode() matches decode_rs8().
    unsafe { decode::<u8>(rsc, data, par, len, s, no_eras, eras_pos, invmsk, corr) }
}

/// encode_rs16(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[cfg(CONFIG_REED_SOLOMON_ENC16 = "y")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn encode_rs16_rs(
    rsc: *mut bindings::rs_control,
    data: *mut u16,
    len: c_int,
    par: *mut u16,
    invmsk: u16,
) -> c_int {
    // SAFETY: the contract of encode() matches encode_rs16().
    unsafe { encode::<u16>(rsc, data, len, par, invmsk) }
}

/// decode_rs16(), C ABI entry point, see include/linux/rslib.h.
///
/// # Safety
///
/// Same caller contract as C.
#[cfg(CONFIG_REED_SOLOMON_DEC16 = "y")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn decode_rs16_rs(
    rsc: *mut bindings::rs_control,
    data: *mut u16,
    par: *mut u16,
    len: c_int,
    s: *mut u16,
    no_eras: c_int,
    eras_pos: *mut c_int,
    invmsk: u16,
    corr: *mut u16,
) -> c_int {
    // SAFETY: the contract of decode() matches decode_rs16().
    unsafe { decode::<u16>(rsc, data, par, len, s, no_eras, eras_pos, invmsk, corr) }
}

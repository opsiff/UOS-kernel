// SPDX-License-Identifier: GPL-2.0

//! Coders for the external representation of MPIs, mirror of
//! lib/crypto/mpi/mpicoder.c.
//!
//! The C file cannot call the Rust API directly: it goes through these
//! `extern "C"` `*_rs` symbols, and it keeps doing so, because the C
//! file carries the `EXPORT_SYMBOL_GPL()`s.  With CONFIG_RUST=n (or
//! CONFIG_MPILIB=m) the original C implementation in lib/crypto/mpi/
//! mpicoder.c is used instead, so a kernel without Rust support still
//! links.
//!
//! The six entry points mirror mpi_read_raw_data(), mpi_read_from_buffer(),
//! mpi_read_buffer(), mpi_get_buffer(), mpi_write_to_sgl() and
//! mpi_read_raw_from_sgl() (lib/crypto/mpi/mpicoder.c) line for line.
//! The scatterlist walk goes through the `sg_miter_*` bindings and the
//! `bindings::sg_mapping_iter` fields (include/linux/scatterlist.h),
//! which bindgen already sees through include/linux/mpi.h.  The allocation
//! calls use the mpiutil surface and the config-independent
//! `krealloc_node_align`/`kfree` bindings, the same face mpiutil.rs
//! uses.

use core::ffi::{c_int, c_uint, c_void};

use crate::bindings;

/// MAX_EXTERN_MPI_BITS (lib/crypto/mpi/mpicoder.c), the largest external
/// representation this file accepts.
const MAX_EXTERN_MPI_BITS: c_uint = 16384;

/// BYTES_PER_MPI_LIMB (include/linux/mpi.h, BITS_PER_LONG / 8): the limb
/// size is usize-sized by definition.
const BYTES_PER_LIMB: usize = core::mem::size_of::<bindings::mpi_limb_t>();

/// EINVAL (include/uapi/asm-generic/errno-base.h).
const EINVAL: c_int = -22;

/// ENOMEM (include/uapi/asm-generic/errno-base.h).
const ENOMEM: c_int = -12;

/// EOVERFLOW (include/uapi/asm-generic/errno-base.h).
const EOVERFLOW: c_int = -75;

/// ERR_PTR() for the MPI handle type, the mpi_read_* failure report.
fn err_ptr(err: c_int) -> *mut bindings::gcry_mpi {
    (err as isize) as usize as *mut bindings::gcry_mpi
}

/// mpi_get_size() (include/linux/mpi.h): the macro multiplies the `int`
/// `nlimbs` by BYTES_PER_MPI_LIMB in `int` arithmetic, so the wrapping
/// here keeps the two shapes identical.
fn mpi_get_size(a: *mut bindings::gcry_mpi) -> c_uint {
    // SAFETY: `a` is a valid MPI per the caller contract.
    (unsafe { (*a).nlimbs.wrapping_mul(BYTES_PER_LIMB as c_int) }) as c_uint
}

/// count_lzeros() (lib/crypto/mpi/mpicoder.c): the leading zero byte count
/// of the limb array, most significant limb first.
fn count_lzeros(a: *mut bindings::gcry_mpi) -> c_int {
    let mut lzeros: c_int = 0;
    for i in (0..unsafe { (*a).nlimbs }).rev() {
        // SAFETY: `d` holds `nlimbs` limbs for a valid MPI.
        let alimb = unsafe { *(*a).d.add(i as usize) };
        if alimb == 0 {
            lzeros += BYTES_PER_LIMB as c_int;
        } else {
            lzeros += (alimb.leading_zeros() / 8) as c_int;
            break;
        }
    }
    lzeros
}

/// mpi_read_raw_data(), C ABI entry point, see include/linux/mpi.h.
///
/// Reads a big-endian byte stream as a positive integer, the
/// lib/crypto/mpi/mpicoder.c body line for line.
///
/// # Safety
///
/// `xbuffer` must point to `nbytes` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_read_raw_data_rs(
    xbuffer: *const c_void,
    nbytes: usize,
) -> *mut bindings::gcry_mpi {
    let mut buffer = xbuffer as *const u8;
    let mut nbytes = nbytes;
    // SAFETY: the strip reads within the caller-guaranteed window.
    while nbytes > 0 && unsafe { *buffer } == 0 {
        buffer = buffer.wrapping_add(1);
        nbytes -= 1;
    }
    // The C computes in `unsigned`, so the product truncates mod 2^32.
    let mut nbits: c_uint = nbytes.wrapping_mul(8) as c_uint;
    if nbits > MAX_EXTERN_MPI_BITS {
        crate::pr_info!("MPI: mpi too large ({} bits)\n", nbits);
        return core::ptr::null_mut();
    }
    if nbytes > 0 {
        // count_leading_zeros(x) - (BITS_PER_LONG - 8) is the byte`s own
        // leading zero count.
        // SAFETY: the strip loop left `buffer[0]` nonzero.
        nbits -= unsafe { *buffer }.leading_zeros();
    }
    let nlimbs: c_uint = nbytes.div_ceil(BYTES_PER_LIMB) as c_uint;
    // SAFETY: mpi_alloc_rs() is the mpiutil entry point.
    let val = unsafe { crate::mpi::mpiutil::mpi_alloc_rs(nlimbs) };
    if val.is_null() {
        return val;
    }
    // SAFETY: field writes on the freshly allocated struct, in the C order.
    unsafe {
        (*val).nbits = nbits as c_int;
        (*val).sign = 0;
        (*val).nlimbs = nlimbs as c_int;
    }
    if nbytes > 0 {
        let mut i = (BYTES_PER_LIMB - nbytes % BYTES_PER_LIMB) % BYTES_PER_LIMB;
        for j in (1..=nlimbs as usize).rev() {
            let mut a: bindings::mpi_limb_t = 0;
            while i < BYTES_PER_LIMB {
                a = a.wrapping_shl(8);
                // SAFETY: `i` counts inside the strip-validated window.
                a |= unsafe { *buffer } as bindings::mpi_limb_t;
                buffer = buffer.wrapping_add(1);
                i += 1;
            }
            i = 0;
            // SAFETY: `j - 1` is inside the allocated limb array.
            unsafe { *(*val).d.add(j - 1) = a };
        }
    }
    val
}

/// mpi_read_from_buffer(), C ABI entry point, see include/linux/mpi.h.
///
/// Reads the 2-byte length header and the payload it advertises, the
/// lib/crypto/mpi/mpicoder.c body line for line.
///
/// # Safety
///
/// `xbuffer` must point to at least *`ret_nread` readable bytes and
/// `ret_nread` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_read_from_buffer_rs(
    xbuffer: *const c_void,
    ret_nread: *mut c_uint,
) -> *mut bindings::gcry_mpi {
    // SAFETY: caller contract.
    if unsafe { *ret_nread } < 2 {
        return err_ptr(EINVAL);
    }
    let buffer = xbuffer as *const u8;
    // SAFETY: the first two bytes are inside the >= 2 window.
    let nbits: c_uint =
        ((unsafe { *buffer } as c_uint) << 8) | (unsafe { *buffer.add(1) } as c_uint);
    if nbits > MAX_EXTERN_MPI_BITS {
        crate::pr_info!("MPI: mpi too large ({} bits)\n", nbits);
        return err_ptr(EINVAL);
    }
    let nbytes: c_uint = nbits.div_ceil(8);
    // SAFETY: caller contract.
    if nbytes + 2 > unsafe { *ret_nread } {
        crate::pr_info!(
            "MPI: mpi larger than buffer nbytes={} ret_nread={}\n",
            nbytes,
            unsafe { *ret_nread }
        );
        return err_ptr(EINVAL);
    }
    // SAFETY: the advertised payload window follows the 2-byte header.
    let val = unsafe { mpi_read_raw_data_rs(buffer.add(2) as *const c_void, nbytes as usize) };
    if val.is_null() {
        return err_ptr(ENOMEM);
    }
    // SAFETY: caller contract.
    unsafe { *ret_nread = nbytes + 2 };
    val
}

/// mpi_read_buffer(), C ABI entry point, see include/linux/mpi.h.
///
/// Serializes `a` big-endian into `buf` without the leading zero bytes,
/// the lib/crypto/mpi/mpicoder.c body line for line.  `nbytes` receives
/// the byte count (the bytes still needed on EOVERFLOW).
///
/// # Safety
///
/// `a` must be a valid MPI; `buf` must hold `buf_len` writable bytes;
/// `nbytes` and, when non-NULL, `sign` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_read_buffer_rs(
    a: *mut bindings::gcry_mpi,
    buf: *mut u8,
    buf_len: c_uint,
    nbytes: *mut c_uint,
    sign: *mut c_int,
) -> c_int {
    if buf.is_null() || nbytes.is_null() {
        return EINVAL;
    }
    // SAFETY: caller contract; the C reads the same fields first.
    if !sign.is_null() {
        unsafe { *sign = (*a).sign };
    }
    let n = mpi_get_size(a);
    let lzeros = count_lzeros(a);
    let want = n.wrapping_sub(lzeros as c_uint);
    // SAFETY: caller contract.
    if buf_len < want {
        unsafe { *nbytes = want };
        return EOVERFLOW;
    }
    // SAFETY: caller contract.
    unsafe { *nbytes = want };
    let mut p = buf;
    // SAFETY: `nlimbs` bounds the limb array.
    let mut i = unsafe { (*a).nlimbs - 1 - lzeros / BYTES_PER_LIMB as c_int };
    let mut lz = lzeros % BYTES_PER_LIMB as c_int;
    while i >= 0 {
        // SAFETY: `i` is inside the limb array.
        let be = unsafe { *(*a).d.add(i as usize) }.to_be_bytes();
        let take = BYTES_PER_LIMB - lz as usize;
        // SAFETY: the loop advances `p` by exactly `want` bytes in total,
        // the caller-guaranteed buffer window.
        unsafe {
            core::ptr::copy_nonoverlapping(be.as_ptr().add(lz as usize), p, take);
        }
        p = p.wrapping_add(take);
        lz = 0;
        i -= 1;
    }
    0
}

/// mpi_get_buffer(), C ABI entry point, see include/linux/mpi.h.
///
/// Returns a kmalloc`d big-endian serialization of `a`, NULL on error,
/// the lib/crypto/mpi/mpicoder.c body line for line.  The caller frees the
/// returned buffer.
///
/// # Safety
///
/// `a` must be a valid MPI; `nbytes` and, when non-NULL, `sign` must
/// be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_get_buffer_rs(
    a: *mut bindings::gcry_mpi,
    nbytes: *mut c_uint,
    sign: *mut c_int,
) -> *mut c_void {
    if nbytes.is_null() {
        return core::ptr::null_mut();
    }
    let mut n = mpi_get_size(a);
    if n == 0 {
        n += 1;
    }
    // SAFETY: a NULL object plus the kmalloc alignment is the kmalloc()
    // equivalent, the mpiutil.rs allocation face.
    let buf = unsafe {
        bindings::krealloc_node_align(
            core::ptr::null(),
            n as usize,
            bindings::ARCH_KMALLOC_MINALIGN,
            bindings::GFP_KERNEL,
            bindings::NUMA_NO_NODE,
        )
    } as *mut u8;
    if buf.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `buf` holds `n` bytes; `nbytes`/`sign` per caller contract.
    let ret = unsafe { mpi_read_buffer_rs(a, buf, n, nbytes, sign) };
    if ret != 0 {
        // SAFETY: `buf` came from the allocation above.
        unsafe { bindings::kfree(buf as *const c_void) };
        return core::ptr::null_mut();
    }
    buf as *mut c_void
}

/// mpi_write_to_sgl(), C ABI entry point, see include/linux/mpi.h.
///
/// Exports the MPI into a scatterlist big-endian, `nbytes` bytes in
/// total with leading zero fill, the lib/crypto/mpi/mpicoder.c body line
/// for line.
///
/// # Safety
///
/// `a` must be a valid MPI; `sgl` must hold at least `nbytes`
/// writable bytes in total; `sign`, when non-NULL, must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_write_to_sgl_rs(
    a: *mut bindings::gcry_mpi,
    sgl: *mut bindings::scatterlist,
    nbytes: c_uint,
    sign: *mut c_int,
) -> c_int {
    let n = mpi_get_size(a);
    // SAFETY: caller contract.
    if !sign.is_null() {
        unsafe { *sign = (*a).sign };
    }
    if nbytes < n {
        return EOVERFLOW;
    }
    // SAFETY: the sgl window is caller-guaranteed.
    let nents = unsafe { bindings::sg_nents_for_len(sgl, nbytes as bindings::u64_) };
    if nents < 0 {
        return EINVAL;
    }
    let mut miter = bindings::sg_mapping_iter::default();
    // SAFETY: `nents` is the sg_nents_for_len() result for this window.
    unsafe {
        bindings::sg_miter_start(
            &mut miter,
            sgl,
            nents as c_uint,
            bindings::SG_MITER_ATOMIC | bindings::SG_MITER_TO_SG,
        );
        bindings::sg_miter_next(&mut miter);
    }
    let mut buf_len: c_int = miter.length as c_int;
    let mut p2 = miter.addr as *mut u8;
    let mut nbytes = nbytes;
    while nbytes > n {
        let i = core::cmp::min(nbytes - n, buf_len as c_uint);
        // SAFETY: the current mapping window is writable.
        unsafe { core::ptr::write_bytes(p2, 0, i as usize) };
        p2 = p2.wrapping_add(i as usize);
        nbytes -= i;
        buf_len -= i as c_int;
        if buf_len == 0 {
            // SAFETY: advance within the started iteration.
            unsafe { bindings::sg_miter_next(&mut miter) };
            buf_len = miter.length as c_int;
            p2 = miter.addr as *mut u8;
        }
    }
    for i in (0..unsafe { (*a).nlimbs }).rev() {
        // SAFETY: `i` is inside the limb array.
        let be = unsafe { *(*a).d.add(i as usize) }.to_be_bytes();
        let mut x = 0;
        while x < BYTES_PER_LIMB {
            // SAFETY: the current mapping window is writable.
            unsafe { *p2 = be[x] };
            p2 = p2.wrapping_add(1);
            x += 1;
            buf_len -= 1;
            if buf_len == 0 {
                // SAFETY: advance within the started iteration.
                unsafe { bindings::sg_miter_next(&mut miter) };
                buf_len = miter.length as c_int;
                p2 = miter.addr as *mut u8;
            }
        }
    }
    // SAFETY: the iteration was started above.
    unsafe { bindings::sg_miter_stop(&mut miter) };
    0
}

/// mpi_read_raw_from_sgl(), C ABI entry point, see include/linux/mpi.h.
///
/// Allocates an MPI and reads it from a scatterlist, the
/// lib/crypto/mpi/mpicoder.c body line for line, including the
/// consumed-offset continuation across the two miter phases.
///
/// # Safety
///
/// `sgl` must hold at least `nbytes` readable bytes in total.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mpi_read_raw_from_sgl_rs(
    sgl: *mut bindings::scatterlist,
    nbytes: c_uint,
) -> *mut bindings::gcry_mpi {
    let mut nbytes = nbytes;
    // SAFETY: the sgl window is caller-guaranteed.
    let ents = unsafe { bindings::sg_nents_for_len(sgl, nbytes as bindings::u64_) };
    if ents < 0 {
        return core::ptr::null_mut();
    }
    let mut miter = bindings::sg_mapping_iter::default();
    // SAFETY: `ents` is the sg_nents_for_len() result for this window.
    unsafe {
        bindings::sg_miter_start(
            &mut miter,
            sgl,
            ents as c_uint,
            bindings::SG_MITER_ATOMIC | bindings::SG_MITER_FROM_SG,
        );
    }
    let mut lzeros: c_int = 0;
    let mut len: c_uint = 0;
    let mut buff: *const u8 = core::ptr::null();
    while nbytes > 0 {
        // SAFETY: `buff` points inside the current mapping while `len` > 0.
        while len != 0 && unsafe { *buff } == 0 && (lzeros as c_uint) < nbytes {
            lzeros += 1;
            len -= 1;
            buff = buff.wrapping_add(1);
        }
        // SAFETY: `buff` points inside the current mapping while `len` > 0.
        if len != 0 && unsafe { *buff } != 0 {
            break;
        }
        // SAFETY: advance within the started iteration.
        unsafe { bindings::sg_miter_next(&mut miter) };
        buff = miter.addr as *const u8;
        len = miter.length as c_uint;
        nbytes -= lzeros as c_uint;
        lzeros = 0;
    }
    miter.consumed = lzeros as usize;
    nbytes -= lzeros as c_uint;
    let mut nbits: c_uint = nbytes.wrapping_mul(8);
    if nbits > MAX_EXTERN_MPI_BITS {
        // SAFETY: the iteration was started above.
        unsafe { bindings::sg_miter_stop(&mut miter) };
        crate::pr_info!("MPI: mpi too large ({} bits)\n", nbits);
        return core::ptr::null_mut();
    }
    if nbytes > 0 {
        // SAFETY: the skip loop left `buff[0]` nonzero.
        nbits -= unsafe { *buff }.leading_zeros();
    }
    // SAFETY: the iteration was started above.
    unsafe { bindings::sg_miter_stop(&mut miter) };
    let nlimbs: c_uint = nbytes.div_ceil(BYTES_PER_LIMB as c_uint);
    // SAFETY: mpi_alloc_rs() is the mpiutil entry point.
    let val = unsafe { crate::mpi::mpiutil::mpi_alloc_rs(nlimbs) };
    if val.is_null() {
        return val;
    }
    // SAFETY: field writes on the freshly allocated struct, in the C order.
    unsafe {
        (*val).nbits = nbits as c_int;
        (*val).sign = 0;
        (*val).nlimbs = nlimbs as c_int;
    }
    if nbytes == 0 {
        return val;
    }
    // The C keeps `int j` so the counter may drop to -1 after the last
    // (most significant) limb without tripping an unsigned wrap.
    let mut j: isize = nlimbs as isize - 1;
    let mut a: bindings::mpi_limb_t = 0;
    let mut z = (BYTES_PER_LIMB - nbytes as usize % BYTES_PER_LIMB) % BYTES_PER_LIMB;
    // SAFETY: each call returns the next mapping or false at the end.
    while unsafe { bindings::sg_miter_next(&mut miter) } {
        buff = miter.addr as *const u8;
        let take = core::cmp::min(miter.length, nbytes as usize) as c_uint;
        nbytes -= take;
        for x in 0..take as usize {
            a = a.wrapping_shl(8);
            // SAFETY: within the current mapping window.
            a |= unsafe { *buff } as bindings::mpi_limb_t;
            buff = buff.wrapping_add(1);
            if (z + x + 1) % BYTES_PER_LIMB == 0 {
                // SAFETY: `j` is inside the allocated limb array.
                unsafe { *(*val).d.add(j as usize) = a };
                a = 0;
                j -= 1;
            }
        }
        z += take as usize;
    }
    val
}

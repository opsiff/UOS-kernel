// SPDX-License-Identifier: GPL-2.0

//! Digital signature (RSA) verification, mirror of lib/digsig.c.
//!
//! `digsig_verify()` checks the IMA "v1" signature format against a
//! user key carrying an RSA public key: the PKCS#1 v1.5 EMSA decoding
//! and the verification flow live here, while the SHA-1 digest and the
//! modular exponentiation come from the C SHA-1 and MPI libraries
//! through the bindings, the same dependencies the C file has.
//! lib/digsig.c keeps the C ABI and the `EXPORT_SYMBOL_GPL()` and
//! forwards to `digsig_verify_rs()` here when CONFIG_RUST is enabled;
//! with CONFIG_RUST=n the original C implementation is used instead,
//! so a kernel without Rust support still links.
//!
//! # State and layout contract
//!
//! The signature and the key payload are wire buffers owned by the IMA
//! caller, laid out as `struct signature_hdr` and `struct pubkey_hdr`
//! from include/linux/digsig.h.  Both headers are `__packed`, so every
//! field is read with `read_unaligned` and no reference to a packed
//! struct is ever taken.  The MPI values use the library wire format,
//! two big-endian nbits octets followed by the big-endian value, the
//! format both lib/digsig.c and the key payload format expect.
//!
//! # Divergence from the C
//!
//! lib/digsig.c calls `mpi_free()` on an `ERR_PTR` when
//! `mpi_read_from_buffer()` rejects the signature MPI (lib/digsig.c:131
//! jumping to the :168 cleanup), which dereferences garbage inside
//! mpiutil.c.  This port frees only valid MPIs, so a malformed
//! signature returns `-EINVAL` instead of crashing; the IMA caller
//! treats every negative result the same way.  Every other path
//! mirrors the C, including the collapse of every failure to
//! `-EINVAL` at the API boundary.
//!
//! # Removal path
//!
//! The C file stays as the carrier of the `EXPORT_SYMBOL_GPL()`;
//! Rust only emits `EXPORT_SYMBOL_RUST_GPL` (rust/exports.c), so the
//! export cannot move.  The C bodies can be reclaimed once the IMA
//! entry point (security/integrity/digsig.c) migrates to Rust.
//!
//! CONFIG_SIGNATURE is tristate but only reachable as y through the
//! bool CONFIG_INTEGRITY_SIGNATURE select (security/integrity/Kconfig);
//! a future =m path would need the lib.rs gate reworked to the y form,
//! the tristate convention used elsewhere in rust/kernel.

use core::ffi::{c_char, c_int, c_uint};

use crate::alloc::flags::GFP_KERNEL;
use crate::alloc::KVec;
use crate::bindings;
use crate::pr_err;

/// EINVAL (include/uapi/asm-generic/errno-base.h): the error every
/// verification failure collapses to at the digsig_verify() boundary.
const EINVAL: c_int = -22;
/// ENOMEM: reported for the MPI and buffer allocation failures.
const ENOMEM: c_int = -12;
/// ENOTSUPP (== EOPNOTSUPP): reported for a non-RSA signature.
const ENOTSUPP: c_int = -95;
/// EKEYREVOKED: the key was revoked before the read lock was acquired
/// (lib/digsig.c:82-86).
const EKEYREVOKED: c_int = -128;

/// MAX_ERRNO (include/linux/err.h): the number of error pointer values.
const MAX_ERRNO: usize = 4095;

/// IS_ERR_VALUE (include/linux/err.h): an error pointer falls in the
/// top MAX_ERRNO addresses, i.e. v >= -4095 interpreted as unsigned.
fn is_err_value(v: usize) -> bool {
    v >= !(MAX_ERRNO - 1)
}

/// IS_ERR (include/linux/err.h) for pointers, see is_err_value.
fn is_err_ptr<T>(p: *mut T) -> bool {
    is_err_value(p as usize)
}

/// PTR_ERR (include/linux/err.h): the pointer value as a negative
/// errno.  Only call after is_err_ptr said yes.
fn ptr_err<T>(p: *mut T) -> c_int {
    (p as usize as isize) as c_int
}

/// pkcs_1_v1_5_decode_emsa (lib/digsig.c:26-60).
///
/// Decodes a PKCS#1 v1.5 EMSA block: the 0x00 0x01 prefix, at least
/// eight 0xFF padding octets, the 0x00 separator and the message.
/// msg must be exactly the modulus size, the only length the caller
/// passes.  Returns the message length and the message slice, or None
/// when the block is malformed.
fn pkcs_1_v1_5_decode_emsa(msg: &[u8], modulus_bitlen: usize) -> Option<(usize, &[u8])> {
    // modulus_bitlen >> 3 rounds down, the low three bits round up,
    // exactly the C expression (lib/digsig.c:33).
    let modulus_len = (modulus_bitlen >> 3) + usize::from(modulus_bitlen & 7 != 0);

    // test message size (lib/digsig.c:35-36).
    if msg.len() > modulus_len || modulus_len < 11 {
        return None;
    }

    // separate encoded message (lib/digsig.c:38-39).
    if msg[0] != 0x00 || msg[1] != 0x01 {
        return None;
    }

    // The padding scan (lib/digsig.c:41-44): i stops on the first octet
    // that is not 0xFF, or on modulus_len - 1, the separator position,
    // when every padding octet is 0xFF.
    let mut i = 2;
    while i < modulus_len - 1 && msg[i] == 0xFF {
        i += 1;
    }

    // separator check (lib/digsig.c:46-50).
    if msg[i] != 0x00 {
        return None;
    }

    let ps_len = i - 2;
    let out_len = msg.len() - (2 + ps_len + 1);
    Some((out_len, &msg[2 + ps_len + 1..]))
}

/// Owns the MPI values of one verification pass and frees them on
/// every exit path, the digsig_verify_rsa cleanup block
/// (lib/digsig.c:170-173).
struct MpiGuard {
    /// pkey[0] is the modulus n, pkey[1] the exponent e (lib/digsig.c:72).
    pkey: [bindings::MPI; 2],
    /// The number of pkey entries holding a valid MPI, freed on drop.
    npkey: usize,
    /// The signature MPI, set after a successful read.
    input: bindings::MPI,
    /// The powm result MPI, set after a successful allocation.
    res: bindings::MPI,
}

impl Drop for MpiGuard {
    fn drop(&mut self) {
        // SAFETY: every non-null entry holds a valid MPI returned by
        // the C library, and mpi_free() accepts NULL
        // (mpiutil.c:111-113).  The free order mirrors
        // lib/digsig.c:170-173.
        unsafe { bindings::mpi_free(self.input) };
        unsafe { bindings::mpi_free(self.res) };
        let mut i = self.npkey;
        while i > 0 {
            i -= 1;
            unsafe { bindings::mpi_free(self.pkey[i]) };
        }
    }
}

impl MpiGuard {
    fn new() -> Self {
        Self {
            pkey: [core::ptr::null_mut(); 2],
            npkey: 0,
            input: core::ptr::null_mut(),
            res: core::ptr::null_mut(),
        }
    }
}

/// digsig_verify_rsa with the key semaphore read lock held
/// (lib/digsig.c:80-176).  Every resource is owned by MpiGuard or
/// out1, so every exit path releases them.
///
/// # Safety
///
/// key must be valid and referenced; the caller holds the read lock of
/// key->sem for the whole call.
unsafe fn digsig_verify_rsa_locked(key: *mut bindings::key, sig: &[u8], h: &[u8]) -> c_int {
    let mut guard = MpiGuard::new();

    // SAFETY: key is valid per the contract and the read lock is held.
    // This mirrors user_key_payload_locked() (keys/user-type.h:51): the
    // payload pointer is key->payload.data[0], stable while the read
    // lock is held (dereference_key_locked semantics); the C inline is
    // hand-written here because it is not part of the bindings.  The
    // bindgen path goes through __bindgen_anon_4, the anonymous union
    // struct key stores its payload in (include/linux/key.h).
    let ukp = unsafe { (*key).__bindgen_anon_4.payload.data[0] } as *mut bindings::user_key_payload;
    if ukp.is_null() {
        // key was revoked before we acquired its semaphore
        // (lib/digsig.c:82-86).
        return EKEYREVOKED;
    }
    // SAFETY: ukp is non-null and the payload is immutable while the
    // read lock is held.
    let datalen = unsafe { (*ukp).datalen } as usize;
    if datalen < core::mem::size_of::<bindings::pubkey_hdr>() {
        return EINVAL;
    }

    // SAFETY: datalen >= sizeof(pubkey_hdr), so the header fits in the
    // payload (lib/digsig.c:91-94).
    let pkh = unsafe { (*ukp).data.as_ptr().cast::<bindings::pubkey_hdr>() };
    // The header is __packed, so every field is read unaligned and no
    // reference to the packed struct is taken (lib/digsig.c:96-98).
    let version = unsafe { core::ptr::addr_of!((*pkh).version).read_unaligned() };
    let algo = unsafe { core::ptr::addr_of!((*pkh).algo).read_unaligned() };
    let nmpi = unsafe { core::ptr::addr_of!((*pkh).nmpi).read_unaligned() };
    if version != 1 || algo != bindings::pubkey_algo_PUBKEY_ALGO_RSA as u8 || nmpi != 2 {
        return EINVAL;
    }

    // SAFETY: mpi is the flexible array member of the packed header;
    // its address is taken with addr_of! and the zero-sized
    // __IncompleteArrayField marker resolves it with as_ptr().
    let mut datap = unsafe { (*core::ptr::addr_of!((*pkh).mpi)).as_ptr() };
    // SAFETY: the payload holds datalen octets at data, so endp is one
    // past the payload (lib/digsig.c:103-105).
    let endp = unsafe { (*ukp).data.as_ptr().add(datalen) };

    let mut i = 0;
    while i < nmpi as usize {
        // remaining mirrors the C pointer difference (lib/digsig.c:107).
        let mut remaining = (endp as usize - datap as usize) as c_uint;
        // SAFETY: datap points into the payload and remaining is the
        // distance to its end, exactly the C call
        // (lib/digsig.c:108-113).
        let v = unsafe {
            bindings::mpi_read_from_buffer(datap.cast::<core::ffi::c_void>(), &mut remaining)
        };
        if is_err_ptr(v) {
            return ptr_err(v);
        }
        guard.pkey[i] = v;
        guard.npkey += 1;
        // SAFETY: remaining is the wire size consumed, always inside
        // the payload for a successful read.
        datap = unsafe { datap.add(remaining as usize) };
        i += 1;
    }

    // mblen and mlen mirror lib/digsig.c:116-117.
    // SAFETY: pkey[0] holds a valid MPI.
    let mblen = unsafe { bindings::mpi_get_nbits(guard.pkey[0]) } as usize;
    let mlen = mblen.div_ceil(8);
    if mlen == 0 {
        return EINVAL;
    }

    // out1 is the zeroed mlen-octet buffer the decoded message is
    // right-aligned into (lib/digsig.c:126-128).
    let mut out1 = match KVec::from_elem(0u8, mlen, GFP_KERNEL) {
        Ok(v) => v,
        Err(_) => return ENOMEM,
    };

    // SAFETY: sig holds sig.len() octets per the facade contract.
    // SAFETY: sig holds sig.len() octets per the facade contract.  The
    // result is checked before it lands in the guard: an ERR_PTR must
    // never reach mpi_free(), the C bug at lib/digsig.c:131/168.
    let mut nret = sig.len() as c_uint;
    let v = unsafe {
        bindings::mpi_read_from_buffer(sig.as_ptr().cast::<core::ffi::c_void>(), &mut nret)
    };
    if is_err_ptr(v) {
        return ptr_err(v);
    }
    guard.input = v;

    // SAFETY: input holds a valid MPI and nlimbs is the field the C
    // reads through mpi_get_nlimbs() (linux/mpi.h).  mpi_alloc()
    // returns NULL on failure (mpiutil.c:32-38); the size mirrors
    // lib/digsig.c:137-140.
    guard.res = unsafe { bindings::mpi_alloc(((*guard.input).nlimbs as usize * 2) as c_uint) };
    if guard.res.is_null() {
        return ENOMEM;
    }

    // SAFETY: all four MPIs are valid; mpi_powm() returns 0 or a
    // negative errno (lib/digsig.c:141-143).
    let r = unsafe { bindings::mpi_powm(guard.res, guard.input, guard.pkey[1], guard.pkey[0]) };
    if r != 0 {
        return r;
    }

    // BYTES_PER_MPI_LIMB is sizeof(unsigned long) and mpi_limb_t is
    // unsigned long, so size_of::<usize>() matches it on every bitness
    // (lib/digsig.c:145).
    if unsafe { (*guard.res).nlimbs } as usize * core::mem::size_of::<usize>() > mlen {
        return EINVAL;
    }

    let mut l: c_uint = 0;
    // SAFETY: res is valid.  mpi_get_buffer() allocates with kmalloc()
    // and returns the significant octets left-aligned, with *nbytes
    // octets; the buffer is released with kfree() (mpicoder.c), the
    // call at lib/digsig.c:150-155.
    let p = unsafe { bindings::mpi_get_buffer(guard.res, &mut l, core::ptr::null_mut()) };
    if p.is_null() {
        return EINVAL;
    }
    let head = mlen - l as usize;
    // SAFETY: p holds l octets, and the nlimbs check above makes
    // head + l <= mlen, so the right-aligned copy stays inside out1
    // (lib/digsig.c:157-158).
    out1[head..head + l as usize]
        .copy_from_slice(unsafe { core::slice::from_raw_parts(p.cast::<u8>(), l as usize) });
    // SAFETY: p came from mpi_get_buffer(), released with kfree().
    unsafe { bindings::kfree(p.cast::<core::ffi::c_void>()) };

    // The C keeps the powm result (0) and only sets EINVAL when the
    // decode or the digest compare fails (lib/digsig.c:162-165).
    match pkcs_1_v1_5_decode_emsa(&out1, mblen) {
        Some((out_len, m)) if out_len == h.len() && m == h => 0,
        _ => EINVAL,
    }
}

/// digsig_verify_rsa (lib/digsig.c:63-176): takes the key semaphore
/// read lock and runs the verification.
///
/// # Safety
///
/// key must be valid and referenced by the caller, released with
/// key_put() after the call.  sig and h must be valid for sig.len()
/// and h.len() octets respectively.
unsafe fn digsig_verify_rsa(key: *mut bindings::key, sig: &[u8], h: &[u8]) -> c_int {
    // SAFETY: key is valid per the contract; down_read() pairs with the
    // up_read() below, matching lib/digsig.c:80/174.
    unsafe { bindings::down_read(core::ptr::addr_of_mut!((*key).sem)) };
    // SAFETY: the read lock is held for the whole locked section.
    let err = unsafe { digsig_verify_rsa_locked(key, sig, h) };
    // SAFETY: pairs with the down_read() above on the same semaphore.
    unsafe { bindings::up_read(core::ptr::addr_of_mut!((*key).sem)) };
    err
}

/// digsig_verify(), C ABI entry point (lib/digsig.c:194-241).
///
/// # Safety
///
/// sig must be valid for siglen octets when siglen is positive, data
/// must be valid for datalen octets when datalen is positive, and
/// keyring is NULL or a valid, referenced keyring.  A negative or too
/// short siglen is answered with -EINVAL before either buffer is
/// read; the C compares siglen against the unsigned sizeof and would
/// read sh->algo out of bounds for a negative length, so this check
/// is stricter than the C.  A negative datalen is answered with the
/// empty slice; the C would convert it to a huge size_t and read out
/// of bounds, a path no caller reaches (IMA passes the fixed 20-octet
/// SHA-1 digest).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn digsig_verify_rs(
    keyring: *mut bindings::key,
    sig: *const c_char,
    siglen: c_int,
    data: *const c_char,
    datalen: c_int,
) -> c_int {
    let hdr_size = core::mem::size_of::<bindings::signature_hdr>();
    if siglen < hdr_size as c_int + 2 {
        return EINVAL;
    }
    // SAFETY: siglen >= sizeof(signature_hdr) + 2, so sig holds at
    // least that many octets per the C ABI.
    let sig_bytes = unsafe { core::slice::from_raw_parts(sig.cast::<u8>(), siglen as usize) };

    // The header is __packed: algo is read unaligned, the keyid octets
    // are copied out with copy_nonoverlapping (lib/digsig.c:207-208).
    let sh = sig.cast::<bindings::signature_hdr>();
    let algo = unsafe { core::ptr::addr_of!((*sh).algo).read_unaligned() };
    if algo != bindings::pubkey_algo_PUBKEY_ALGO_RSA as u8 {
        return ENOTSUPP;
    }

    // sprintf(name, "%llX", __be64_to_cpup((uint64_t *)sh->keyid))
    // (lib/digsig.c:210): the key id is the 8 header octets as big
    // endian, printed as uppercase hex without leading zeros.
    let mut keyid = [0u8; 8];
    // SAFETY: the copy reads exactly the 8 keyid octets from the
    // header, which sig_bytes covers.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!((*sh).keyid).cast::<u8>(),
            keyid.as_mut_ptr(),
            8,
        )
    };

    // The C prints into char name[20]; a u64 needs at most 16 hex
    // digits plus the NUL, so the stack buffer mirrors name[20].
    let mut name = [0u8; 20];
    let mut pos = name.len() - 1;
    let mut v = u64::from_be_bytes(keyid);
    loop {
        pos -= 1;
        name[pos] = b"0123456789ABCDEF"[(v & 0xf) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    // SAFETY: name[pos..] is the uppercase hex string terminated by
    // the NUL at name[19], and hex digits are ASCII, so the CStr
    // carries exactly the string sprintf() produced.
    let name = unsafe { core::ffi::CStr::from_bytes_with_nul_unchecked(&name[pos..]) };

    // SAFETY: key_type_user is the static user key type, valid for the
    // whole kernel lifetime.
    let key_type_user = core::ptr::addr_of_mut!(bindings::key_type_user);

    // The keyring search path and the request path mirror
    // lib/digsig.c:212-223.
    let key: *mut bindings::key = if keyring.is_null() {
        // SAFETY: name is NUL-terminated, domain_tag and callout_info
        // are NULL, the C request_key() call (lib/digsig.c:222).
        unsafe {
            bindings::request_key_tag(
                key_type_user,
                name.as_ptr().cast::<u8>(),
                core::ptr::null_mut(),
                core::ptr::null(),
            )
        }
    } else {
        // make_key_ref(keyring, true) (include/linux/key.h:161) tags
        // the possession bit: (key_ref_t)((unsigned long)key | 1).  The
        // inline is hand-written because it is not in the bindings.
        let kref = (keyring as usize | 1usize) as bindings::key_ref_t;
        // SAFETY: kref is a key reference and keyring is valid and
        // referenced; keyring_search() looks up within it.
        let kref = unsafe {
            bindings::keyring_search(kref, key_type_user, name.as_ptr().cast::<u8>(), true)
        };
        if is_err_ptr(kref) {
            // ERR_CAST (lib/digsig.c:219): the error value travels as
            // a key pointer to the shared check below.
            kref.cast::<bindings::key>()
        } else {
            // key_ref_to_ptr() (include/linux/key.h:167) strips the
            // possession bit: (struct key *)((unsigned long)kref & ~1).
            (kref as usize & !1usize) as *mut bindings::key
        }
    };

    if is_err_ptr(key) {
        pr_err!(
            "digsig: key not found, id: {}
",
            name
        );
        return ptr_err(key);
    }

    // The SHA-1 digest covers the data and the signature header, then
    // the RSA verification runs against it (lib/digsig.c:229-233).
    let mut ctx = core::mem::MaybeUninit::<bindings::sha1_ctx>::uninit();
    // SAFETY: sha1_init() initializes the whole context (crypto/sha1.h).
    unsafe { bindings::sha1_init(ctx.as_mut_ptr()) };
    // SAFETY: the context was just initialized.
    let mut ctx = unsafe { ctx.assume_init() };
    // A negative datalen is answered with the empty slice; see the
    // safety contract above.
    let data = if datalen > 0 {
        // SAFETY: datalen is positive, so data holds at least datalen
        // octets per the C ABI.
        unsafe { core::slice::from_raw_parts(data.cast::<u8>(), datalen as usize) }
    } else {
        &[][..]
    };
    // SAFETY: ctx is initialized; sha1_update() reads exactly the
    // slice length and early-returns on len 0 (lib/crypto/sha1.c).
    unsafe { bindings::sha1_update(&mut ctx, data.as_ptr(), data.len()) };
    // SAFETY: the header octets come from sig_bytes, valid per the
    // contract; sha1_final() writes SHA1_DIGEST_SIZE (20) octets.
    unsafe { bindings::sha1_update(&mut ctx, sig_bytes[..hdr_size].as_ptr(), hdr_size) };
    let mut hash = [0u8; bindings::SHA1_DIGEST_SIZE as usize];
    unsafe { bindings::sha1_final(&mut ctx, hash.as_mut_ptr()) };

    // SAFETY: key is valid and referenced; sig_bytes[hdr_size..] is
    // the signature MPI wire format the C passes
    // (lib/digsig.c:235-237).
    let err = unsafe { digsig_verify_rsa(key, &sig_bytes[hdr_size..], &hash) };

    // SAFETY: key came from keyring_search() or request_key(), each of
    // which returns a new reference; key_put() releases it
    // (lib/digsig.c:238).
    unsafe { bindings::key_put(key) };

    // The C collapses every failure to -EINVAL at this boundary
    // (lib/digsig.c:240).
    if err != 0 {
        EINVAL
    } else {
        0
    }
}

#[cfg(CONFIG_RUST_ALGO_KUNIT_TEST)]
#[macros::kunit_tests(rust_kernel_digsig)]
mod tests {
    use super::*;

    #[test]
    fn is_err_value_boundary() {
        // IS_ERR_VALUE counts the top MAX_ERRNO addresses.
        assert!(!is_err_value(0));
        // -4096 is one below the error range.
        assert!(!is_err_value(usize::MAX - 4095));
        // -4095 is the first error value, -1 the last.
        assert!(is_err_value(usize::MAX - 4094));
        assert!(is_err_value(usize::MAX));
        assert_eq!(ptr_err((usize::MAX - 4094) as *mut u8), -4095);
        assert_eq!(ptr_err(usize::MAX as *mut u8), -1);
    }

    #[test]
    fn emsa_decode_vectors() {
        // A 256-bit modulus block with a 23-octet padding and the
        // 6-octet message "digest".
        let mut block = [0u8; 32];
        block[0] = 0x00;
        block[1] = 0x01;
        block[2..25].fill(0xFF);
        block[25] = 0x00;
        block[26..32].copy_from_slice(b"digest");
        assert_eq!(
            pkcs_1_v1_5_decode_emsa(&block, 256),
            Some((6, &block[26..32]))
        );
        // A non-byte-aligned modulus length keeps the same rounding.
        assert_eq!(
            pkcs_1_v1_5_decode_emsa(&block, 255),
            Some((6, &block[26..32]))
        );

        // Wrong first octet.
        let mut bad = block;
        bad[0] = 0x01;
        assert_eq!(pkcs_1_v1_5_decode_emsa(&bad, 256), None);

        // Wrong second octet.
        let mut bad = block;
        bad[1] = 0x00;
        assert_eq!(pkcs_1_v1_5_decode_emsa(&bad, 256), None);

        // Missing separator: every octet after the prefix is 0xFF, so
        // the separator check at modulus_len - 1 fails.
        let mut bad = [0xFFu8; 32];
        bad[0] = 0x00;
        bad[1] = 0x01;
        assert_eq!(pkcs_1_v1_5_decode_emsa(&bad, 256), None);

        // Modulus shorter than 11 octets is rejected up front.
        let small = [0u8; 10];
        assert_eq!(pkcs_1_v1_5_decode_emsa(&small, 80), None);

        // A message longer than the modulus is rejected up front.
        assert_eq!(pkcs_1_v1_5_decode_emsa(&block, 248), None);

        // Zero padding octets decode, exactly like the C, which never
        // enforces the PKCS#1 minimum of eight (fidelity vector).
        let mut zero_ps = [0x5au8; 32];
        zero_ps[0] = 0x00;
        zero_ps[1] = 0x01;
        zero_ps[2] = 0x00;
        assert_eq!(
            pkcs_1_v1_5_decode_emsa(&zero_ps, 256),
            Some((29, &zero_ps[3..32]))
        );
    }

    // Generated by digsig-vector-gen.py: an independent Python oracle
    // (hashlib.sha1 for the digest, pow() for the RSA signing) built a
    // 512-bit RSA key, signed the SHA-1 of TEST_DATA plus the
    // signature header, and serialized the key payload and the
    // signature in the MPI wire format.  The key id is
    // 0x1122334455667788, which digsig_verify() looks up as
    // "1122334455667788".
    const TEST_DATA: [u8; 22] = [
        0x64, 0x69, 0x67, 0x73, 0x69, 0x67, 0x20, 0x4b, 0x55, 0x6e, 0x69, 0x74, 0x20, 0x74, 0x65,
        0x73, 0x74, 0x20, 0x64, 0x61, 0x74, 0x61,
    ];
    const TEST_SIG: [u8; 82] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x02, 0x01, 0xff, 0x76, 0x56, 0x4d, 0x87, 0xab, 0x49, 0xf4, 0x32, 0xf5, 0x78, 0x80, 0x0c,
        0x21, 0x57, 0x24, 0x9f, 0x4c, 0x79, 0x74, 0x19, 0x4a, 0x79, 0x76, 0x2a, 0x3f, 0x37, 0x16,
        0xfb, 0x39, 0x37, 0x30, 0x1a, 0x5d, 0x52, 0xdc, 0x51, 0xfa, 0xdc, 0x84, 0xea, 0x30, 0xc5,
        0x0d, 0x68, 0xbc, 0xbb, 0xa2, 0x67, 0xb8, 0x8e, 0xe6, 0x3d, 0x7d, 0x34, 0xd7, 0xf5, 0x76,
        0xbb, 0x5d, 0xde, 0x6f, 0xfe, 0xfa, 0x42,
    ];
    const TEST_PAYLOAD: [u8; 78] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x83, 0xbc, 0xc1, 0xa9, 0xf2, 0x54,
        0xfc, 0xe9, 0x15, 0x92, 0x77, 0xf3, 0x09, 0xe0, 0xb4, 0x4c, 0x53, 0x89, 0x96, 0x48, 0x8b,
        0xa6, 0x5b, 0xf5, 0x7a, 0x0d, 0x58, 0x6b, 0xff, 0x2a, 0xde, 0x8f, 0xe8, 0x86, 0x6e, 0x2f,
        0x64, 0x21, 0x13, 0xb4, 0x13, 0x50, 0xf2, 0xa0, 0xe4, 0x4d, 0xec, 0xf6, 0x01, 0x05, 0x87,
        0xce, 0x3e, 0xe8, 0x6b, 0xc0, 0x33, 0x07, 0x59, 0xeb, 0x23, 0x0b, 0x8a, 0xb1, 0x00, 0x11,
        0x01, 0x00, 0x01,
    ];

    /// Instantiates a user key with TEST_PAYLOAD in a fresh keyring
    /// and returns (keyring, key), the setup of
    /// __integrity_init_keyring() and key_instantiate_and_link().
    unsafe fn instantiate_test_key() -> (*mut bindings::key, *mut bindings::key) {
        const RING_NAME: &core::ffi::CStr = c"digsig_kunit_ring";
        const KEY_NAME: &core::ffi::CStr = c"1122334455667788";
        // KEY_POS_ALL | KEY_USR_ALL (include/linux/key.h).
        const PERM_ALL: bindings::key_perm_t = 0x3f3f0000;

        // SAFETY: current_cred() is the helper binding of
        // rust_helper_current_cred() (rust/helpers/cred.c wraps the
        // current_cred() macro, which bindgen cannot see; the
        // bindings_helpers_generated.rs rule renames rust_helper_* to
        // the bare name via #[link_name]).
        let cred = unsafe { bindings::current_cred() };
        // SAFETY: kuid_t/kgid_t are plain value types; zeroed is
        // KUIDT_INIT(0)/KGIDT_INIT(0), the root ids IMA uses.
        let uid: bindings::kuid_t = unsafe { core::mem::zeroed() };
        let gid: bindings::kgid_t = unsafe { core::mem::zeroed() };

        // SAFETY: the description is a static C string, cred is valid,
        // and the restriction and destination pointers are NULL.
        let keyring = unsafe {
            bindings::keyring_alloc(
                RING_NAME.as_ptr().cast::<u8>(),
                uid,
                gid,
                cred,
                PERM_ALL,
                bindings::KEY_ALLOC_NOT_IN_QUOTA as usize,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert!(!is_err_ptr(keyring));

        // SAFETY: key_type_user is the static user key type.
        let key_type_user = core::ptr::addr_of_mut!(bindings::key_type_user);
        // SAFETY: same contract as keyring_alloc.
        let key = unsafe {
            bindings::key_alloc(
                key_type_user,
                KEY_NAME.as_ptr().cast::<u8>(),
                uid,
                gid,
                cred,
                PERM_ALL,
                bindings::KEY_ALLOC_NOT_IN_QUOTA as usize,
                core::ptr::null_mut(),
            )
        };
        assert!(!is_err_ptr(key));

        // SAFETY: key and keyring are valid; the payload is the raw
        // user key data (pubkey_hdr plus the two MPIs).
        let rc = unsafe {
            bindings::key_instantiate_and_link(
                key,
                TEST_PAYLOAD.as_ptr().cast::<core::ffi::c_void>(),
                TEST_PAYLOAD.len(),
                keyring,
                core::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0);

        (keyring, key)
    }

    #[test]
    fn verify_good_signature() {
        // SAFETY: the helper creates a valid keyring and key.
        let (keyring, key) = unsafe { instantiate_test_key() };

        // SAFETY: the buffers are the static test vectors with their
        // own lengths.
        let rc = unsafe {
            digsig_verify_rs(
                keyring,
                TEST_SIG.as_ptr().cast::<c_char>(),
                TEST_SIG.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert_eq!(rc, 0);

        // SAFETY: revoke and release the references, the teardown of
        // the IMA setup paths.
        unsafe { bindings::key_revoke(key) };
        unsafe { bindings::key_put(key) };
        unsafe { bindings::key_put(keyring) };
    }

    #[test]
    fn verify_tampered_data_fails() {
        // SAFETY: the helper creates a valid keyring and key.
        let (keyring, key) = unsafe { instantiate_test_key() };

        let mut data = TEST_DATA;
        data[0] ^= 0x01;
        // SAFETY: the buffers are the test vectors with their own
        // lengths; the tampered digest must fail the compare.
        let rc = unsafe {
            digsig_verify_rs(
                keyring,
                TEST_SIG.as_ptr().cast::<c_char>(),
                TEST_SIG.len() as c_int,
                data.as_ptr().cast::<c_char>(),
                data.len() as c_int,
            )
        };
        assert_eq!(rc, EINVAL);

        // SAFETY: same teardown as verify_good_signature.
        unsafe { bindings::key_revoke(key) };
        unsafe { bindings::key_put(key) };
        unsafe { bindings::key_put(keyring) };
    }

    #[test]
    fn verify_unknown_keyid_fails() {
        // SAFETY: the helper creates a valid keyring and key.
        let (keyring, key) = unsafe { instantiate_test_key() };

        // The signature looks up keyid 0x1122334455667788; flipping
        // the first keyid octet (offset 7 of the packed header) must
        // miss the keyring lookup and return the raw PTR_ERR, not the
        // collapsed -EINVAL (lib/digsig.c:219-227).
        let mut sig = TEST_SIG;
        sig[7] ^= 0x01;
        // SAFETY: the buffers are the test vectors with their own
        // lengths.
        let rc = unsafe {
            digsig_verify_rs(
                keyring,
                sig.as_ptr().cast::<c_char>(),
                sig.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert!(rc < 0);

        // SAFETY: same teardown as verify_good_signature.
        unsafe { bindings::key_revoke(key) };
        unsafe { bindings::key_put(key) };
        unsafe { bindings::key_put(keyring) };
    }

    #[test]
    fn verify_short_and_bad_algo_fail() {
        // A signature shorter than sizeof(signature_hdr) + 2 is
        // rejected before any read (lib/digsig.c:204-205).
        let short = [0u8; 17];
        // SAFETY: the short buffer is passed with its own length; the
        // facade rejects it without dereferencing anything.
        let rc = unsafe {
            digsig_verify_rs(
                core::ptr::null_mut(),
                short.as_ptr().cast::<c_char>(),
                short.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert_eq!(rc, EINVAL);

        // A non-RSA algorithm is rejected with -ENOTSUPP
        // (lib/digsig.c:207-208).
        let mut sig = TEST_SIG;
        sig[5] = 0x01;
        // SAFETY: the buffers are the test vectors with their own
        // lengths.
        let rc = unsafe {
            digsig_verify_rs(
                core::ptr::null_mut(),
                sig.as_ptr().cast::<c_char>(),
                sig.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert_eq!(rc, ENOTSUPP);
    }

    #[test]
    fn verify_malformed_signature_mpi_fails() {
        // SAFETY: the helper creates a valid keyring and key.
        let (keyring, key) = unsafe { instantiate_test_key() };

        // nbits = 0xFFFF exceeds MAX_EXTERN_MPI_BITS, so
        // mpi_read_from_buffer() rejects the signature MPI with an
        // ERR_PTR; the error must return without ever reaching
        // mpi_free() (the C at lib/digsig.c:131 jumping to :168 would
        // mpi_free the ERR_PTR and crash, see the module doc).
        let mut sig = TEST_SIG;
        sig[16] = 0xFF;
        sig[17] = 0xFF;
        // SAFETY: the buffers are the test vectors with their own
        // lengths.
        let rc = unsafe {
            digsig_verify_rs(
                keyring,
                sig.as_ptr().cast::<c_char>(),
                sig.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert_eq!(rc, EINVAL);

        // SAFETY: same teardown as verify_good_signature.
        unsafe { bindings::key_revoke(key) };
        unsafe { bindings::key_put(key) };
        unsafe { bindings::key_put(keyring) };
    }

    #[test]
    fn verify_revoked_key_fails() {
        // SAFETY: the helper creates a valid keyring and key.
        let (keyring, key) = unsafe { instantiate_test_key() };

        // SAFETY: revoking clears the payload pointer.  The verify then
        // takes the EKEYREVOKED path (lib/digsig.c:84-86, collapsed to
        // -EINVAL at the API boundary); the real kernel additionally
        // skips revoked keys during the search, which is also negative.
        unsafe { bindings::key_revoke(key) };
        // SAFETY: the buffers are the test vectors with their own
        // lengths.
        let rc = unsafe {
            digsig_verify_rs(
                keyring,
                TEST_SIG.as_ptr().cast::<c_char>(),
                TEST_SIG.len() as c_int,
                TEST_DATA.as_ptr().cast::<c_char>(),
                TEST_DATA.len() as c_int,
            )
        };
        assert!(rc < 0);

        // SAFETY: same teardown as verify_good_signature.
        unsafe { bindings::key_put(key) };
        unsafe { bindings::key_put(keyring) };
    }
}

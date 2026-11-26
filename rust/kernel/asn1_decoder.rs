// SPDX-License-Identifier: GPL-2.0

//! ASN.1 BER/DER/CER bytestream decoder, mirror of `lib/asn1_decoder.c`.
//!
//! `asn1_ber_decoder_rs()` interprets the bytecode that
//! `scripts/asn1_compiler.c` emits into the generated `.asn1.c` files (the
//! `machine` arrays of `crypto/asymmetric_keys/x509.asn1.c`,
//! `fs/smb/client/cifs_spnego_negtokeninit.asn1.c` and the like), exactly
//! like `asn1_ber_decoder()` does, and calls the caller-supplied action
//! functions on the matched tags.
//!
//! # Why the C file stays
//!
//! The single entry point is `EXPORT_SYMBOL_GPL` (`lib/asn1_decoder.c`),
//! and Rust could carry the export on its own: `rust/exports.c` emits
//! `EXPORT_SYMBOL_RUST_GPL` automatically for `no_mangle` `_rs` symbols.
//! What Rust cannot carry is the `CONFIG_RUST=n` build: the
//! in-tree consumers are not gated on `RUST`:
//!
//! ```text
//! crypto/asymmetric_keys/mscode_parser.c   (1 site)
//! crypto/asymmetric_keys/pkcs7_parser.c    (1 site)
//! crypto/asymmetric_keys/pkcs8_parser.c    (1 site)
//! crypto/asymmetric_keys/x509_cert_parser.c (2 sites)
//! crypto/ecdsa-x962.c                      (1 site)
//! crypto/ecrdsa.c                          (2 sites)
//! crypto/rsa_helper.c                      (2 sites)
//! fs/smb/client/asn1.c                     (1 site)
//! fs/smb/server/asn1.c                     (2 sites)
//! net/ipv4/netfilter/nf_nat_snmp_basic_main.c (1 site)
//! security/keys/trusted-keys/trusted_tpm2.c (1 site)
//! ```
//!
//! `lib/asn1_decoder.c` therefore keeps the C ABI and the original
//! implementation under `#else`, the A2 shape of the project's lib harvest
//! candidates scheme (its section 1). The export is GPL-only, so the end
//! state is whole-file deletion, not a permanent shim.
//!
//! # Machine format contract
//!
//! Every bytecode position, flag bit and tag constant below is a stable ABI:
//! the machine bytes are compiled into the generated `.asn1.c` files as
//! literals, so a change to `include/linux/asn1_ber_bytecode.h` or
//! `include/linux/asn1.h` must change the decoder together with them.
//! Because the enumerators and `#define`s come from two headers and bindgen
//! emits them under names that differ by source (the enumerators are prefixed
//! with their enum type, e.g. `asn1_opcode_ASN1_OP_MATCH`), the constants
//! are kept as local copies annotated with the C source line; the smoke
//! harness asserts every value against the real bindgen output of those
//! headers, and the differential harness runs the decoder against machines
//! produced by the real `scripts/asn1_compiler.c`, so a drifted constant
//! fails the harness instead of silently misdecoding.
//!
//! # Divergences from C
//!
//! - The `pr_debug()` tracing is not carried over: C compiles it out
//!   unless `DEBUG` is defined, so there is no runtime difference. The two
//!   `pr_err()` sites are kept.
//! - A reserved opcode reads the op-length table entry as 0 where C reads
//!   past the 41-entry table. Both paths end in `-EBADMSG`; only the
//!   reserved-opcode `pr_err()` line can differ.
//! - A gap opcode with an op-length of 0 (`0x06`, `0x07`, `0x0c`-`0x0f`,
//!   `0x10`, `0x12`, `0x14`, `0x16`, `0x17`) is rejected with `-EBADMSG`
//!   up front. The C decoder loops forever on the subset of them whose
//!   skip condition fires (`0x07`, `0x0d`, `0x0f`, `0x10`, `0x12`, `0x14`,
//!   `0x16`, `0x17`: the condition advances `pc` by the zero op length); the
//!   compiler never emits these values, so only a corrupted machine can
//!   reach the difference.
//! - A `NULL` action function pointer returns `-EBADMSG` where C would
//!   call through it (undefined behaviour).
//!
//! # Removal path
//!
//! The C implementation can be deleted once every consumer below is
//! migrated. Each criterion is rerunnable on the tree:
//!
//! 1. No real call sites left (comment and doc references excluded):
//!    `git grep -nwF asn1_ber_decoder -- '*.c' '*.h'` must show only
//!    `lib/asn1_decoder.c`, `include/linux/asn1_decoder.h` and pure
//!    comment or doc mentions. Current: the 15 call sites above.
//! 2. The object is no longer built: `git grep -n 'asn1_decoder' -- lib/Makefile`
//!    must print nothing (currently `lib/Makefile` line 296).
//! 3. Both files are gone: `test ! -e lib/asn1_decoder.c` and
//!    `test ! -e include/linux/asn1_decoder.h` must succeed.
//! 4. The transitional `_rs` name is gone: `git grep -n asn1_ber_decoder_rs -- rust/ lib/`
//!    must print nothing, and the transition-symbols.md entry is removed.
//! 5. Module ABI: if out-of-tree modules still use the symbol, switch to
//!    `#[export]` before deleting the C file so the GPL-only export in
//!    ksymtab survives the deletion.

#[cfg(test)]
use core::ffi::c_uchar;
use core::ffi::{c_int, c_void};

use crate::bindings;
use crate::pr_err;

/// Opcode values (`enum asn1_opcode`, include/linux/asn1_ber_bytecode.h),
/// kept only for the values the match arms name; the full enumeration and the
/// gaps are in the C header, and the harness asserts the values against the
/// real bindgen output. The opcodes 0x00..=0x0b, 0x11, 0x13, 0x15 and
/// 0x18..=0x28 are emitted by asn1_compiler; the gaps are reserved values
/// whose C switch has no case.
const ASN1_OP_MATCH: u8 = 0x00;
/// Test-only: the hand-built machines in the tests module use MATCH_ACT.
#[cfg(test)]
const ASN1_OP_MATCH_ACT: u8 = 0x02;
const ASN1_OP_MATCH_ACT_OR_SKIP: u8 = 0x03;
const ASN1_OP_MATCH_JUMP: u8 = 0x04;
const ASN1_OP_MATCH_JUMP_OR_SKIP: u8 = 0x05;
const ASN1_OP_MATCH_ANY: u8 = 0x08;
const ASN1_OP_MATCH_ANY_ACT_OR_SKIP: u8 = 0x0b;
const ASN1_OP_COND_MATCH_OR_SKIP: u8 = 0x11;
const ASN1_OP_COND_MATCH_ACT_OR_SKIP: u8 = 0x13;
const ASN1_OP_COND_MATCH_JUMP_OR_SKIP: u8 = 0x15;
const ASN1_OP_COND_MATCH_ANY: u8 = 0x18;
const ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP: u8 = 0x1b;
const ASN1_OP_COND_FAIL: u8 = 0x1c;
const ASN1_OP_COMPLETE: u8 = 0x1d;
const ASN1_OP_ACT: u8 = 0x1e;
const ASN1_OP_MAYBE_ACT: u8 = 0x1f;
const ASN1_OP_END_SEQ: u8 = 0x20;
const ASN1_OP_END_SET: u8 = 0x21;
/// Test-only: the hand-built machines in the tests module use END_SEQ_OF.
#[cfg(test)]
const ASN1_OP_END_SEQ_OF: u8 = 0x22;
const ASN1_OP_END_SET_ACT: u8 = 0x25;
const ASN1_OP_END_SET_OF_ACT: u8 = 0x27;
const ASN1_OP_RETURN: u8 = 0x28;

/// Opcode bit flags (`#define`s in include/linux/asn1_ber_bytecode.h).
const ASN1_OP_MATCH__SKIP: u8 = 0x01;
const ASN1_OP_MATCH__ACT: u8 = 0x02;
const ASN1_OP_MATCH__ANY: u8 = 0x08;
const ASN1_OP_MATCH__COND: u8 = 0x10;
/// The highest opcode that consumes a tag from the data stream.
const ASN1_OP__MATCHES_TAG: u8 = ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP;
const ASN1_OP_END__OF: u8 = 0x02;
const ASN1_OP_END__ACT: u8 = 0x04;

/// Tag class bits (`#define`s in include/linux/asn1.h).
const ASN1_CONS_BIT: u8 = 0x20;
const ASN1_LONG_TAG: u8 = 0x1f;
const ASN1_INDEFINITE_LENGTH: u8 = 0x80;

/// `ASN1_EOC` (`enum asn1_tag`, include/linux/asn1.h): End Of Contents.
const ASN1_EOC: u8 = 0x00;

/// Decoder flags (lib/asn1_decoder.c): `#define FLAG_*`.
const FLAG_INDEFINITE_LENGTH: u8 = 0x01;
const FLAG_MATCHED: u8 = 0x02;
const FLAG_LAST_MATCHED: u8 = 0x04;
const FLAG_CONS: u8 = 0x20;

/// `#define NR_CONS_STACK` (lib/asn1_decoder.c): the constructed-type
/// stack depth limit, mirrored on the jump stack by `NR_JUMP_STACK`.
const NR_CONS_STACK: usize = 10;
const NR_JUMP_STACK: usize = 10;

/// `EBADMSG` (include/uapi/asm-generic/errno.h): every decode error.
const EBADMSG: c_int = -74;
/// `EMSGSIZE` (include/uapi/asm-generic/errno.h): datalen > 65535.
const EMSGSIZE: c_int = -90;

/// `asn1_op_lengths[]` (lib/asn1_decoder.c), indexed by opcode: the byte
/// count each opcode occupies in the machine stream. The gaps are reserved
/// opcodes and hold 0, exactly like the C table's zeroed gaps.
const OP_LENGTHS: [u8; 41] = [
    2, 2, 3, 3, 3, 3, 0, 0, 1, 1, 2, 2, 0, 0, 0, 0, 0, 2, 0, 3, 0, 3, 0, 0, 1, 1, 2, 2, 1, 1, 2, 2,
    1, 1, 2, 2, 2, 2, 3, 3, 1,
];

/// Mirror of `asn1_find_indefinite_length()` (lib/asn1_decoder.c): scans
/// forward from `*dp` for the EOC (0x00 0x00) that closes the innermost
/// indefinite-length constructed value, counting nested indefinite levels.
///
/// On success returns true with `*dp` moved past the EOC and `*len` set to
/// the element length. The caller passes a copy of its own cursor, so the
/// error side only has to return false (the C side writes the cursor back on
/// error as well, but into that same discarded copy).
///
/// # Safety
///
/// `data` must point to at least `datalen` readable bytes and
/// `*dp <= datalen` must hold, the caller's loop invariant.
unsafe fn find_indefinite_length(
    data: *const u8,
    datalen: usize,
    dp: &mut usize,
    len: &mut usize,
) -> bool {
    // SAFETY: the caller's contract, plus every advance below is guarded by
    // a bound check first, keeping dp <= datalen.
    unsafe {
        let mut dp_ = *dp;
        let mut indef_level = 1u32;

        loop {
            // next_tag: missing EOC and data overrun both end in -EBADMSG.
            if datalen - dp_ < 2 {
                return false;
            }

            // Extract a tag from the data.
            let tag = *data.add(dp_);
            dp_ += 1;
            if tag == ASN1_EOC {
                // It appears to be an EOC.
                if *data.add(dp_) != 0 {
                    return false; // invalid EOC
                }
                dp_ += 1;
                indef_level -= 1;
                if indef_level <= 0 {
                    *len = dp_ - *dp;
                    *dp = dp_;
                    return true;
                }
                continue;
            }

            if (tag & 0x1f) == ASN1_LONG_TAG {
                // Skip the continuation octets of a long-form tag.
                loop {
                    if datalen - dp_ < 2 {
                        return false; // data overrun
                    }
                    let tmp = *data.add(dp_);
                    dp_ += 1;
                    if tmp & 0x80 == 0 {
                        break;
                    }
                }
            }

            // Extract the length.
            let mut len_ = *data.add(dp_) as usize;
            dp_ += 1;
            if len_ > 0x7f {
                if len_ == ASN1_INDEFINITE_LENGTH as usize {
                    // Indefinite length.
                    if tag & ASN1_CONS_BIT == 0 {
                        return false; // indefinite len primitive
                    }
                    indef_level += 1;
                    continue;
                }
                let mut n = len_ - 0x80;
                if n > core::mem::size_of::<usize>() - 1 {
                    return false; // length too long
                }
                if n > datalen - dp_ {
                    return false; // data overrun
                }
                len_ = 0;
                while n > 0 {
                    len_ = (len_ << 8) | *data.add(dp_) as usize;
                    dp_ += 1;
                    n -= 1;
                }
            }
            // check_length:
            if len_ > datalen - dp_ {
                return false; // data overrun
            }
            dp_ += len_;
        }
    }
}

/// Calls `actions[act]` (a C `asn1_action_t`) with the current match
/// state, mirroring the two `actions[act](...)` sites in
/// lib/asn1_decoder.c.
///
/// # Safety
///
/// `actions` must point to an array whose `act` entry is valid,
/// `context` must be the value the decoder was given, and `value` must
/// point to `len` readable bytes.
unsafe fn call_action(
    actions: *const bindings::asn1_action_t,
    act: usize,
    context: *mut c_void,
    hdr: u8,
    tag: u8,
    value: *const u8,
    len: usize,
) -> c_int {
    // SAFETY: the caller guarantees the act entry is valid.
    unsafe {
        match *actions.add(act) {
            // The NULL case is a defined divergence from C, which would
            // call through the NULL pointer.
            Some(action) => action(context, hdr as usize, tag, value.cast::<c_void>(), len),
            None => EBADMSG,
        }
    }
}

/// A decode failure whose report must be printed from safe code: the
/// kernel `pr_err!` macro (`print_macro!`) carries its own `unsafe`
/// block, which the compiler flags as `unused_unsafe` under `-D warnings`
/// when the invocation is nested inside the decoder's `unsafe` block.
enum Report {
    /// Gap opcode or the unreachable default arm.
    Reserved { op: u8, pc: usize },
    /// COMPLETE with a non-empty jump or cons stack.
    Stacks { jsp: usize, csp: usize },
}

/// `asn1_ber_decoder()`, C ABI entry point (include/linux/asn1_decoder.h).
///
/// Decodes BER/DER/CER encoded ASN.1 data according to a bytecode pattern
/// produced by asn1_compiler. Action functions are called on marked tags to
/// allow the caller to retrieve significant data. Returns 0 on success, the
/// action's negative error if an action fails, and -EBADMSG or -EMSGSIZE on
/// a decode error, exactly like the C implementation.
///
/// # Safety
///
/// `decoder` must point to a live `struct asn1_decoder` whose machine,
/// actions and lengths describe the bytecode; `data` must point to
/// `datalen` readable bytes; `context` is passed through to the actions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn asn1_ber_decoder_rs(
    decoder: *const bindings::asn1_decoder,
    context: *mut c_void,
    data: *const u8,
    datalen: usize,
) -> c_int {
    // SAFETY: the caller's contract above. Every data access below is
    // preceded by a bound check that keeps dp <= datalen, the invariant
    // that makes the datalen - dp arithmetic safe. The block yields the
    // failure to report; the report is printed from safe code afterwards
    // (see the match below the block).
    let report = unsafe {
        let machine = (*decoder).machine;
        let actions = (*decoder).actions;
        let machlen = (*decoder).machlen;

        let mut datalen = datalen;
        let mut pc = 0usize;
        let mut dp = 0usize;
        let mut tdp = 0usize;
        let mut len = 0usize;
        let mut tag = 0u8;
        let mut optag: u8;
        let mut hdr = 0u8;
        let mut flags = 0u8;
        let mut csp = 0usize;
        let mut jsp = 0usize;
        let mut cons_dp_stack = [0u16; NR_CONS_STACK];
        let mut cons_datalen_stack = [0u16; NR_CONS_STACK];
        let mut cons_hdrlen_stack = [0u8; NR_CONS_STACK];
        let mut jump_stack = [0u8; NR_JUMP_STACK];

        if datalen > 65535 {
            return EMSGSIZE;
        }

        loop {
            // next_op (lib/asn1_decoder.c).
            if pc >= machlen {
                return EBADMSG; // machine overrun
            }
            let op = *machine.add(pc);
            // The table entry for a reserved opcode is 0 instead of the C
            // side's out-of-bounds read; both end in -EBADMSG (see the
            // module docs).
            let op_len = OP_LENGTHS.get(op as usize).copied().unwrap_or(0) as usize;
            if op_len == 0 {
                // Gap opcode: reject up front instead of letting the skip
                // condition loop on the zero op length (module docs). The
                // report is printed from safe code after the loop.
                break Report::Reserved { op, pc };
            }
            if pc + op_len > machlen {
                return EBADMSG; // machine overrun
            }

            // If this command is meant to match a tag, then do that before
            // evaluating the command.
            if op <= ASN1_OP__MATCHES_TAG {
                // Skip conditional matches if possible.
                if (op & ASN1_OP_MATCH__COND != 0 && flags & FLAG_MATCHED != 0)
                    || (op & ASN1_OP_MATCH__SKIP != 0 && dp == datalen)
                {
                    flags &= !FLAG_LAST_MATCHED;
                    pc += op_len;
                    continue;
                }

                flags = 0;
                hdr = 2;

                // Extract a tag from the data.
                if datalen - dp < 2 {
                    return EBADMSG; // data overrun
                }
                tag = *data.add(dp);
                dp += 1;
                if (tag & 0x1f) == ASN1_LONG_TAG {
                    return EBADMSG; // long tag not supported
                }

                if op & ASN1_OP_MATCH__ANY != 0 {
                    // MATCH_ANY: no tag check.
                } else {
                    // Extract the tag from the machine: either CONS or PRIM
                    // are permitted in the data when CONS is not set in the
                    // op stream, otherwise CONS is mandatory.
                    optag = *machine.add(pc + 1);
                    flags |= optag & FLAG_CONS;

                    // Determine whether the tag matched.
                    let mut tmp = optag ^ tag;
                    tmp &= !(optag & ASN1_CONS_BIT);
                    if tmp != 0 {
                        // All odd-numbered tags are MATCH_OR_SKIP.
                        if op & ASN1_OP_MATCH__SKIP != 0 {
                            pc += op_len;
                            dp -= 1;
                            continue;
                        }
                        return EBADMSG; // tag mismatch
                    }
                }
                flags |= FLAG_MATCHED;

                len = *data.add(dp) as usize;
                dp += 1;
                if len > 0x7f {
                    if len == ASN1_INDEFINITE_LENGTH as usize {
                        // Indefinite length.
                        if tag & ASN1_CONS_BIT == 0 {
                            return EBADMSG; // indefinite len primitive
                        }
                        flags |= FLAG_INDEFINITE_LENGTH;
                        if 2 > datalen - dp {
                            return EBADMSG; // data overrun
                        }
                    } else {
                        let mut n = len - 0x80;
                        if n > 2 {
                            return EBADMSG; // length too long
                        }
                        if n > datalen - dp {
                            return EBADMSG; // data overrun
                        }
                        hdr += n as u8;
                        len = 0;
                        while n > 0 {
                            len = (len << 8) | *data.add(dp) as usize;
                            dp += 1;
                            n -= 1;
                        }
                        if len > datalen - dp {
                            return EBADMSG; // data overrun
                        }
                    }
                } else if len > datalen - dp {
                    return EBADMSG; // data overrun
                }

                if flags & FLAG_CONS != 0 {
                    // For expected compound forms, stack the positions of
                    // the start and end of the data. dp and datalen fit u16
                    // because datalen <= 65535 was checked above.
                    if csp >= NR_CONS_STACK {
                        return EBADMSG; // cons stack overflow
                    }
                    cons_dp_stack[csp] = dp as u16;
                    cons_hdrlen_stack[csp] = hdr;
                    if flags & FLAG_INDEFINITE_LENGTH == 0 {
                        cons_datalen_stack[csp] = datalen as u16;
                        datalen = dp + len;
                    } else {
                        cons_datalen_stack[csp] = 0;
                    }
                    csp += 1;
                }

                tdp = dp;
            }

            // Decide how to handle the operation.
            match op {
                ASN1_OP_MATCH..=ASN1_OP_MATCH_ACT_OR_SKIP
                | ASN1_OP_MATCH_ANY..=ASN1_OP_MATCH_ANY_ACT_OR_SKIP
                | ASN1_OP_COND_MATCH_OR_SKIP
                | ASN1_OP_COND_MATCH_ACT_OR_SKIP
                | ASN1_OP_COND_MATCH_ANY..=ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP => {
                    if flags & FLAG_CONS == 0 {
                        if flags & FLAG_INDEFINITE_LENGTH != 0 {
                            let mut tmp = dp;
                            // The C decoder copies dp into tmp first: the
                            // scan advances the copy only, and the main
                            // cursor advances by len below.
                            if !find_indefinite_length(data, datalen, &mut tmp, &mut len) {
                                return EBADMSG;
                            }
                        }
                    }

                    if op & ASN1_OP_MATCH__ACT != 0 {
                        let act = if op & ASN1_OP_MATCH__ANY != 0 {
                            *machine.add(pc + 1)
                        } else {
                            *machine.add(pc + 2)
                        } as usize;
                        let ret = call_action(actions, act, context, hdr, tag, data.add(dp), len);
                        if ret < 0 {
                            return ret;
                        }
                    }

                    if flags & FLAG_CONS == 0 {
                        dp += len;
                    }
                    pc += op_len;
                    continue;
                }

                ASN1_OP_MATCH_JUMP
                | ASN1_OP_MATCH_JUMP_OR_SKIP
                | ASN1_OP_COND_MATCH_JUMP_OR_SKIP => {
                    if jsp == NR_JUMP_STACK {
                        return EBADMSG; // jump stack overflow
                    }
                    jump_stack[jsp] = (pc + op_len) as u8;
                    jsp += 1;
                    pc = *machine.add(pc + 2) as usize;
                    continue;
                }

                ASN1_OP_COND_FAIL => {
                    if flags & FLAG_MATCHED == 0 {
                        return EBADMSG; // tag mismatch
                    }
                    pc += op_len;
                    continue;
                }

                ASN1_OP_COMPLETE => {
                    if jsp != 0 || csp != 0 {
                        break Report::Stacks { jsp, csp };
                    }
                    return 0;
                }

                ASN1_OP_END_SEQ..=ASN1_OP_END_SET_OF_ACT => {
                    if (op == ASN1_OP_END_SET || op == ASN1_OP_END_SET_ACT)
                        && flags & FLAG_MATCHED == 0
                    {
                        return EBADMSG; // tag mismatch
                    }
                    if csp <= 0 {
                        return EBADMSG; // cons stack underflow
                    }
                    csp -= 1;
                    tdp = cons_dp_stack[csp] as usize;
                    hdr = cons_hdrlen_stack[csp];
                    len = datalen;
                    datalen = cons_datalen_stack[csp] as usize;
                    if datalen == 0 {
                        // Indefinite length: check for the EOC.
                        datalen = len;
                        if datalen - dp < 2 {
                            return EBADMSG; // data overrun
                        }
                        if *data.add(dp) != 0 {
                            dp += 1;
                            if op & ASN1_OP_END__OF != 0 {
                                dp -= 1;
                                csp += 1;
                                pc = *machine.add(pc + 1) as usize;
                                continue;
                            }
                            return EBADMSG; // missing EOC
                        }
                        dp += 1;
                        if *data.add(dp) != 0 {
                            return EBADMSG; // invalid EOC
                        }
                        dp += 1;
                        len = dp - tdp - 2;
                    } else {
                        if dp < len && op & ASN1_OP_END__OF != 0 {
                            datalen = len;
                            csp += 1;
                            pc = *machine.add(pc + 1) as usize;
                            continue;
                        }
                        if dp != len {
                            return EBADMSG; // cons length error
                        }
                        len -= tdp;
                    }

                    if op & ASN1_OP_END__ACT != 0 {
                        let act = if op & ASN1_OP_END__OF != 0 {
                            *machine.add(pc + 2)
                        } else {
                            *machine.add(pc + 1)
                        } as usize;
                        let ret = call_action(actions, act, context, hdr, 0, data.add(tdp), len);
                        if ret < 0 {
                            return ret;
                        }
                    }
                    pc += op_len;
                    continue;
                }

                ASN1_OP_MAYBE_ACT | ASN1_OP_ACT => {
                    if op == ASN1_OP_MAYBE_ACT && flags & FLAG_LAST_MATCHED == 0 {
                        pc += op_len;
                        continue;
                    }
                    let act = *machine.add(pc + 1) as usize;
                    let ret = call_action(actions, act, context, hdr, tag, data.add(tdp), len);
                    if ret < 0 {
                        return ret;
                    }
                    pc += op_len;
                    continue;
                }

                ASN1_OP_RETURN => {
                    if jsp == 0 {
                        return EBADMSG; // jump stack underflow
                    }
                    jsp -= 1;
                    pc = jump_stack[jsp] as usize;
                    flags |= FLAG_MATCHED | FLAG_LAST_MATCHED;
                    continue;
                }

                _ => {
                    // Shouldn't reach here (lib/asn1_decoder.c).
                    break Report::Reserved { op, pc };
                }
            }
        }
    };

    // The kernel pr_err! macro (print_macro!) carries its own unsafe
    // block around call_printk. Invoking it inside the decoder's unsafe
    // block above would nest that block and trip unused_unsafe under the
    // kernel's -D warnings, so the report is matched and printed from
    // safe code instead. Both sites mirror the C pr_err calls.
    match report {
        Report::Reserved { op, pc } => {
            pr_err!(
                "ASN.1 decoder error: Found reserved opcode ({}) pc={}\n",
                op,
                pc
            );
        }
        Report::Stacks { jsp, csp } => {
            pr_err!(
                "ASN.1 decoder error: Stacks not empty at completion ({}, {})\n",
                jsp,
                csp
            );
        }
    }
    EBADMSG
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drift tripwire for the local copies: every value must equal the
    /// real bindgen output of include/linux/asn1_ber_bytecode.h and
    /// include/linux/asn1.h (the smoke bindings shim mirrors it).
    #[test]
    fn constants_match_bindgen() {
        assert_eq!(ASN1_OP_MATCH as u32, bindings::asn1_opcode_ASN1_OP_MATCH);
        assert_eq!(
            ASN1_OP_MATCH_ACT as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_ACT
        );
        assert_eq!(
            ASN1_OP_MATCH_ACT_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_ACT_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_MATCH_JUMP as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_JUMP
        );
        assert_eq!(
            ASN1_OP_MATCH_JUMP_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_JUMP_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_MATCH_ANY as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_ANY
        );
        assert_eq!(
            ASN1_OP_MATCH_ANY_ACT_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_MATCH_ANY_ACT_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_COND_MATCH_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_COND_MATCH_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_COND_MATCH_ACT_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_COND_MATCH_ACT_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_COND_MATCH_JUMP_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_COND_MATCH_JUMP_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_COND_MATCH_ANY as u32,
            bindings::asn1_opcode_ASN1_OP_COND_MATCH_ANY
        );
        assert_eq!(
            ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP as u32,
            bindings::asn1_opcode_ASN1_OP_COND_MATCH_ANY_ACT_OR_SKIP
        );
        assert_eq!(
            ASN1_OP_COND_FAIL as u32,
            bindings::asn1_opcode_ASN1_OP_COND_FAIL
        );
        assert_eq!(
            ASN1_OP_COMPLETE as u32,
            bindings::asn1_opcode_ASN1_OP_COMPLETE
        );
        assert_eq!(ASN1_OP_ACT as u32, bindings::asn1_opcode_ASN1_OP_ACT);
        assert_eq!(
            ASN1_OP_MAYBE_ACT as u32,
            bindings::asn1_opcode_ASN1_OP_MAYBE_ACT
        );
        assert_eq!(
            ASN1_OP_END_SEQ as u32,
            bindings::asn1_opcode_ASN1_OP_END_SEQ
        );
        assert_eq!(
            ASN1_OP_END_SET as u32,
            bindings::asn1_opcode_ASN1_OP_END_SET
        );
        assert_eq!(
            ASN1_OP_END_SEQ_OF as u32,
            bindings::asn1_opcode_ASN1_OP_END_SEQ_OF
        );
        assert_eq!(
            ASN1_OP_END_SET_ACT as u32,
            bindings::asn1_opcode_ASN1_OP_END_SET_ACT
        );
        assert_eq!(
            ASN1_OP_END_SET_OF_ACT as u32,
            bindings::asn1_opcode_ASN1_OP_END_SET_OF_ACT
        );
        assert_eq!(ASN1_OP_RETURN as u32, bindings::asn1_opcode_ASN1_OP_RETURN);
        assert_eq!(ASN1_OP_MATCH__SKIP as u32, bindings::ASN1_OP_MATCH__SKIP);
        assert_eq!(ASN1_OP_MATCH__ACT as u32, bindings::ASN1_OP_MATCH__ACT);
        assert_eq!(ASN1_OP_MATCH__ANY as u32, bindings::ASN1_OP_MATCH__ANY);
        assert_eq!(ASN1_OP_MATCH__COND as u32, bindings::ASN1_OP_MATCH__COND);
        assert_eq!(ASN1_OP_END__OF as u32, bindings::ASN1_OP_END__OF);
        assert_eq!(ASN1_OP_END__ACT as u32, bindings::ASN1_OP_END__ACT);
        assert_eq!(ASN1_CONS_BIT as u32, bindings::ASN1_CONS_BIT);
        assert_eq!(
            ASN1_INDEFINITE_LENGTH as u32,
            bindings::ASN1_INDEFINITE_LENGTH
        );
        assert_eq!(ASN1_EOC as u32, bindings::asn1_tag_ASN1_EOC);
        assert_eq!(ASN1_LONG_TAG as u32, bindings::asn1_tag_ASN1_LONG_TAG);
        assert_eq!(ASN1_OP__MATCHES_TAG as u32, 0x1b);
        assert_eq!(OP_LENGTHS.len(), bindings::asn1_opcode_ASN1_OP__NR as usize);
        assert_eq!(EBADMSG, -74);
        assert_eq!(EMSGSIZE, -90);
    }

    /// Action-call recorder for the decode tests: the calls arrive through
    /// extern "C" function pointers, so the trace has to live in a static.
    static mut N_CALLS: usize = 0;
    static mut TRACE: [TraceEntry; 8] = [TraceEntry::EMPTY; 8];

    /// One recorded action call: the arguments asn1_ber_decoder() passed.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    struct TraceEntry {
        hdrlen: usize,
        tag: u8,
        value: *const u8,
        vlen: usize,
    }

    impl TraceEntry {
        const EMPTY: TraceEntry = TraceEntry {
            hdrlen: 0,
            tag: 0,
            value: core::ptr::null(),
            vlen: 0,
        };
    }

    unsafe extern "C" fn act0(
        context: *mut c_void,
        hdrlen: usize,
        tag: c_uchar,
        value: *const c_void,
        vlen: usize,
    ) -> c_int {
        let _ = context;
        unsafe { record(hdrlen, tag, value.cast(), vlen) }
    }

    unsafe extern "C" fn act1(
        context: *mut c_void,
        hdrlen: usize,
        tag: c_uchar,
        value: *const c_void,
        vlen: usize,
    ) -> c_int {
        let _ = context;
        unsafe { record(hdrlen, tag, value.cast(), vlen) }
    }

    unsafe extern "C" fn act_fail(
        context: *mut c_void,
        hdrlen: usize,
        tag: c_uchar,
        value: *const c_void,
        vlen: usize,
    ) -> c_int {
        let _ = (context, hdrlen, tag, value, vlen);
        -10
    }

    unsafe fn record(hdrlen: usize, tag: c_uchar, value: *const u8, vlen: usize) -> c_int {
        // SAFETY: the tests are single threaded.  The trace is read and
        // written through raw pointers because edition 2024 denies shared
        // references to mutable statics.
        unsafe {
            let i = N_CALLS;
            if i < 8 {
                core::ptr::addr_of_mut!(TRACE)
                    .cast::<TraceEntry>()
                    .add(i)
                    .write(TraceEntry {
                        hdrlen,
                        tag,
                        value,
                        vlen,
                    });
            }
            N_CALLS += 1;
        }
        0
    }

    unsafe fn reset() {
        // SAFETY: the tests are single threaded.
        unsafe {
            N_CALLS = 0;
            // TraceEntry::EMPTY is the all-zero value.
            core::ptr::addr_of_mut!(TRACE)
                .cast::<u8>()
                .write_bytes(0, core::mem::size_of::<[TraceEntry; 8]>());
        }
    }

    fn run(machine: &[u8], data: &[u8]) -> c_int {
        let actions: [bindings::asn1_action_t; 2] = [Some(act0), Some(act1)];
        let decoder = bindings::asn1_decoder {
            machine: machine.as_ptr(),
            machlen: machine.len(),
            actions: actions.as_ptr(),
        };
        // SAFETY: machine and data live for the call.
        unsafe { asn1_ber_decoder_rs(&decoder, core::ptr::null_mut(), data.as_ptr(), data.len()) }
    }

    #[test]
    fn decodes_sequence_of_two_leaves() {
        unsafe { reset() };
        // SEQ { OID [act0], INT [act1] }
        let machine = [
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH_ACT,
            0x06,
            0x00,
            ASN1_OP_MATCH_ACT,
            0x02,
            0x01,
            ASN1_OP_END_SEQ,
            ASN1_OP_COMPLETE,
        ];
        let data = [0x30, 0x08, 0x06, 0x03, 0x2a, 0x86, 0x48, 0x02, 0x01, 0x05];
        assert_eq!(run(&machine, &data), 0);
        // SAFETY: single threaded.
        unsafe {
            let t0 = core::ptr::addr_of!(TRACE)
                .cast::<TraceEntry>()
                .add(0)
                .read();
            let t1 = core::ptr::addr_of!(TRACE)
                .cast::<TraceEntry>()
                .add(1)
                .read();
            let n_calls = N_CALLS;
            assert_eq!(n_calls, 2);
            assert_eq!(t0.hdrlen, 2);
            assert_eq!(t0.tag, 0x06);
            assert_eq!(t0.vlen, 3);
            assert_eq!(t1.hdrlen, 2);
            assert_eq!(t1.tag, 0x02);
            assert_eq!(t1.vlen, 1);
            assert_eq!(*t0.value, 0x2a);
            assert_eq!(*t1.value, 0x05);
        }
    }

    #[test]
    fn decodes_indefinite_length_with_eoc() {
        unsafe { reset() };
        // SEQ { OID [act0] } with an indefinite-length SEQ closed by EOC.
        let machine = [
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH_ACT,
            0x06,
            0x00,
            ASN1_OP_END_SEQ,
            ASN1_OP_COMPLETE,
        ];
        let data = [0x30, 0x80, 0x06, 0x03, 0x2a, 0x86, 0x48, 0x00, 0x00];
        assert_eq!(run(&machine, &data), 0);
        // SAFETY: single threaded.
        unsafe {
            let t0 = core::ptr::addr_of!(TRACE)
                .cast::<TraceEntry>()
                .add(0)
                .read();
            let n_calls = N_CALLS;
            assert_eq!(n_calls, 1);
            assert_eq!(t0.vlen, 3);
        }
    }

    #[test]
    fn decodes_seq_of_loop() {
        unsafe { reset() };
        // SEQ { INT x, SEQ { INT y } * }: the machine layout of a real
        // SEQUENCE OF INTEGER (scripts/asn1_compiler.c output shape).
        let machine = [
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH,
            0x02,
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH_ACT,
            0x02,
            0x01,
            ASN1_OP_END_SEQ_OF,
            6,
            ASN1_OP_END_SEQ,
            ASN1_OP_COMPLETE,
        ];
        // SEQ { INT 0x11, SEQ { INT 0x22, INT 0x33 } }.
        let data = [
            0x30, 0x0b, 0x02, 0x01, 0x11, 0x30, 0x06, 0x02, 0x01, 0x22, 0x02, 0x01, 0x33,
        ];
        assert_eq!(run(&machine, &data), 0);
        // SAFETY: single threaded.
        unsafe {
            let t0 = core::ptr::addr_of!(TRACE)
                .cast::<TraceEntry>()
                .add(0)
                .read();
            let t1 = core::ptr::addr_of!(TRACE)
                .cast::<TraceEntry>()
                .add(1)
                .read();
            let n_calls = N_CALLS;
            assert_eq!(n_calls, 2);
            assert_eq!(t0.vlen, 1);
            assert_eq!(*t0.value, 0x22);
            assert_eq!(t1.vlen, 1);
            assert_eq!(*t1.value, 0x33);
        }
    }

    #[test]
    fn decodes_optional_container_with_jump() {
        unsafe { reset() };
        // SEQ { [SEQ { ANY }] OPTIONAL }, the scripts/asn1_compiler.c layout:
        // MATCH_JUMP_OR_SKIP consumes the member tag, the sub-machine runs
        // the member content and RETURN pops back to the jump plus three.
        let machine = [
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH_JUMP_OR_SKIP,
            0x30,
            7,
            ASN1_OP_END_SEQ,
            ASN1_OP_COMPLETE,
            ASN1_OP_MATCH_ANY,
            ASN1_OP_END_SEQ,
            ASN1_OP_RETURN,
        ];
        // Empty: the jump is skipped and the decoder completes.
        let empty = [0x30, 0x00];
        assert_eq!(run(&machine, &empty), 0);
        // SEQ { SEQ { INT 0x22 } }: the jump runs the sub-machine once.
        let present = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x22];
        assert_eq!(run(&machine, &present), 0);
    }

    #[test]
    fn rejects_oversized_input() {
        let machine = [ASN1_OP_COMPLETE];
        // SAFETY: the machine and a one-byte buffer live for the call.
        let rc = unsafe {
            asn1_ber_decoder_rs(
                &bindings::asn1_decoder {
                    machine: machine.as_ptr(),
                    machlen: machine.len(),
                    actions: core::ptr::null(),
                },
                core::ptr::null_mut(),
                [0u8; 1].as_ptr(),
                65536,
            )
        };
        assert_eq!(rc, EMSGSIZE);
    }

    #[test]
    fn rejects_tag_mismatch() {
        unsafe { reset() };
        let machine = [ASN1_OP_MATCH, 0x30, ASN1_OP_COMPLETE];
        let data = [0x02, 0x01, 0x05];
        assert_eq!(run(&machine, &data), EBADMSG);
    }

    #[test]
    fn rejects_data_overrun() {
        unsafe { reset() };
        let machine = [ASN1_OP_MATCH, 0x30, ASN1_OP_COMPLETE];
        let data = [0x30, 0x05];
        assert_eq!(run(&machine, &data), EBADMSG);
    }

    #[test]
    fn rejects_machine_overrun() {
        unsafe { reset() };
        let machine = [ASN1_OP_MATCH, 0x30];
        let data = [0x30, 0x00];
        assert_eq!(run(&machine, &data), EBADMSG);
    }

    #[test]
    fn rejects_gap_opcodes() {
        // Gap opcodes carry a zero op length; the C decoder loops forever
        // on the skip-condition subset, here they are rejected up front
        // (module docs, Divergences).
        for op in [
            0x06u8, 0x07, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x12, 0x14, 0x16, 0x17,
        ] {
            unsafe { reset() };
            let machine = [op, ASN1_OP_COMPLETE];
            let data = [0x30, 0x00];
            assert_eq!(run(&machine, &data), EBADMSG);
        }
    }

    #[test]
    fn rejects_reserved_opcode() {
        unsafe { reset() };
        let machine = [0x2a, ASN1_OP_COMPLETE];
        let data: [u8; 0] = [];
        assert_eq!(run(&machine, &data), EBADMSG);
    }

    #[test]
    fn action_error_propagates() {
        unsafe { reset() };
        // SEQ { INT [act_fail] }: act_fail is slot 0 of the action table.
        let machine = [
            ASN1_OP_MATCH,
            0x30,
            ASN1_OP_MATCH_ACT,
            0x02,
            0x00,
            ASN1_OP_END_SEQ,
            ASN1_OP_COMPLETE,
        ];
        let data = [0x30, 0x03, 0x02, 0x01, 0x05];
        let actions: [bindings::asn1_action_t; 2] = [Some(act_fail), Some(act1)];
        let decoder = bindings::asn1_decoder {
            machine: machine.as_ptr(),
            machlen: machine.len(),
            actions: actions.as_ptr(),
        };
        // SAFETY: machine and data live for the call.
        let rc = unsafe {
            asn1_ber_decoder_rs(&decoder, core::ptr::null_mut(), data.as_ptr(), data.len())
        };
        assert_eq!(rc, -10);
    }
}

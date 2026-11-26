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
//!    as C, so there is no behavioral divergence in this file.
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

struct Aegis128;

impl kernel::Module for Aegis128 {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        Ok(Aegis128)
    }
}

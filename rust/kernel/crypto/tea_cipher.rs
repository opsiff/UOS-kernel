// SPDX-License-Identifier: GPL-2.0

//! TEA, XTEA and XETA cipher module crate for RFC-006. This commit only wires
//! the crate into the build (Kconfig, Makefiles, bindings and helpers); the
//! algorithm implementations and the crypto_register_algs registration land in
//! the next commit, mirroring crypto/tea.c, the RUST=n fallback.
use kernel::prelude::*;

module! {
    type: TeaCipher,
    name: "tea_cipher",
    authors: ["Rust for Linux Contributors"],
    description: "TEA, XTEA & XETA Cryptographic Algorithms (Rust)",
    license: "GPL",
    alias: ["tea", "crypto-tea", "xtea", "crypto-xtea", "xeta", "crypto-xeta"],
}

struct TeaCipher;

impl kernel::Module for TeaCipher {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // This commit only wires the crate into the build (Kconfig, Makefiles,
        // bindings and helpers); the algorithms and crypto_register_algs land
        // in the next commit.
        Ok(Self)
    }
}

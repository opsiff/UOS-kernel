// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The ChaCha stream cipher (RFC7539)
 *
 * Copyright (C) 2015 Martin Willi
 *
 * The implementation lives in rust/kernel/chacha.rs. This file is its C ABI:
 * chacha_crypt() and hchacha_block() are EXPORT_SYMBOL_GPL, which is what
 * rust/exports.c emits, so the exports stay here while the algorithm runs in
 * Rust. The in-tree consumers call the two entry points directly (crypto/
 * chacha.c for the chacha20/xchacha12/xchacha20 skciphers,
 * lib/crypto/chacha20poly1305.c and its KUnit test), and none of them is
 * gated on CONFIG_RUST, so a CONFIG_RUST=n kernel still needs the C
 * implementation kept under the #else below. The only exports here are
 * GPL-only, so the end state is whole-file deletion once the consumers are
 * migrated; the executable removal path lives in the module docs of
 * rust/kernel/chacha.rs. This is the A2 shape of the project's lib harvest
 * candidates scheme (its section 1).
 */

#include <crypto/chacha.h>
#include <crypto/utils.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>

#ifdef CONFIG_RUST

void chacha_crypt(struct chacha_state *state, u8 *dst, const u8 *src,
		  size_t bytes, int nrounds)
{
	chacha_crypt_rs(state, dst, src, bytes, nrounds);
}
EXPORT_SYMBOL_GPL(chacha_crypt);

void hchacha_block(const struct chacha_state *state,
		   u32 out[HCHACHA_OUT_WORDS], int nrounds)
{
	hchacha_block_rs(state, out, nrounds);
}
EXPORT_SYMBOL_GPL(hchacha_block);

#else /* !CONFIG_RUST */

static void __maybe_unused chacha_crypt_generic(struct chacha_state *state,
						u8 *dst, const u8 *src,
						size_t bytes, int nrounds)
{
	/* aligned to potentially speed up crypto_xor() */
	u8 stream[CHACHA_BLOCK_SIZE] __aligned(sizeof(long));

	while (bytes >= CHACHA_BLOCK_SIZE) {
		chacha_block_generic(state, stream, nrounds);
		crypto_xor_cpy(dst, src, stream, CHACHA_BLOCK_SIZE);
		bytes -= CHACHA_BLOCK_SIZE;
		dst += CHACHA_BLOCK_SIZE;
		src += CHACHA_BLOCK_SIZE;
	}
	if (bytes) {
		chacha_block_generic(state, stream, nrounds);
		crypto_xor_cpy(dst, src, stream, bytes);
	}
}

#ifdef CONFIG_CRYPTO_LIB_CHACHA_ARCH
#include "chacha.h" /* $(SRCARCH)/chacha.h */
#else
#define chacha_crypt_arch chacha_crypt_generic
#define hchacha_block_arch hchacha_block_generic
#endif

void chacha_crypt(struct chacha_state *state, u8 *dst, const u8 *src,
		  size_t bytes, int nrounds)
{
	chacha_crypt_arch(state, dst, src, bytes, nrounds);
}
EXPORT_SYMBOL_GPL(chacha_crypt);

void hchacha_block(const struct chacha_state *state,
		   u32 out[HCHACHA_OUT_WORDS], int nrounds)
{
	hchacha_block_arch(state, out, nrounds);
}
EXPORT_SYMBOL_GPL(hchacha_block);

#ifdef chacha_mod_init_arch
static int __init chacha_mod_init(void)
{
	chacha_mod_init_arch();
	return 0;
}
subsys_initcall(chacha_mod_init);

static void __exit chacha_mod_exit(void)
{
}
module_exit(chacha_mod_exit);
#endif

#endif /* !CONFIG_RUST */

MODULE_DESCRIPTION("ChaCha stream cipher (RFC7539)");
MODULE_LICENSE("GPL");

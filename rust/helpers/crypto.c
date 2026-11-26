// SPDX-License-Identifier: GPL-2.0

#include <linux/sched.h>
#include <linux/string.h>

#include <crypto/aead.h>
#include <crypto/aes-cbc.h>
#include <crypto/aes-cbc-macs.h>
#include <crypto/aes-ctr.h>
#include <crypto/aes-ecb.h>
#include <crypto/aes.h>
#include <crypto/algapi.h>
#include <crypto/hash.h>
#include <crypto/internal/aead.h>
#include <crypto/internal/hash.h>
#include <crypto/internal/skcipher.h>
#include <crypto/scatterwalk.h>
#include <linux/scatterlist.h>

__rust_helper void *rust_helper_crypto_shash_ctx(struct crypto_shash *tfm)
{
	return crypto_shash_ctx(tfm);
}

__rust_helper unsigned int rust_helper_crypto_shash_digestsize(struct crypto_shash *tfm)
{
	return crypto_shash_digestsize(tfm);
}

__rust_helper void *rust_helper_shash_desc_ctx(struct shash_desc *desc)
{
	return shash_desc_ctx(desc);
}

__rust_helper void *rust_helper_crypto_tfm_ctx(struct crypto_tfm *tfm)
{
	return crypto_tfm_ctx(tfm);
}

__rust_helper u32 rust_helper_crypto_tfm_get_flags(struct crypto_tfm *tfm)
{
	return crypto_tfm_get_flags(tfm);
}

__rust_helper struct hash_alg_common *rust_helper_shash_alg_halg(struct shash_alg *alg)
{
	return &alg->halg;
}

__rust_helper void rust_helper_shash_set_name(struct crypto_alg *alg, const char *name)
{
	strscpy(alg->cra_name, name, CRYPTO_MAX_ALG_NAME);
}

__rust_helper void rust_helper_shash_set_driver_name(struct crypto_alg *alg, const char *name)
{
	strscpy(alg->cra_driver_name, name, CRYPTO_MAX_ALG_NAME);
}

__rust_helper int rust_helper_crypto_register_shash(struct shash_alg *alg)
{
	return crypto_register_shash(alg);
}

__rust_helper void rust_helper_crypto_unregister_shash(struct shash_alg *alg)
{
	crypto_unregister_shash(alg);
}

__rust_helper int rust_helper_crypto_register_algs(struct crypto_alg *algs, int count)
{
	return crypto_register_algs(algs, count);
}

__rust_helper void rust_helper_crypto_unregister_algs(struct crypto_alg *algs, int count)
{
	crypto_unregister_algs(algs, count);
}

__rust_helper int rust_helper_crypto_register_alg(struct crypto_alg *alg)
{
	return crypto_register_alg(alg);
}

__rust_helper void rust_helper_crypto_unregister_alg(struct crypto_alg *alg)
{
	crypto_unregister_alg(alg);
}

__rust_helper void *rust_helper_crypto_lskcipher_ctx(struct crypto_lskcipher *tfm)
{
	return crypto_lskcipher_ctx(tfm);
}

__rust_helper int rust_helper_crypto_register_lskcipher(struct lskcipher_alg *alg)
{
	return crypto_register_lskcipher(alg);
}

__rust_helper void rust_helper_crypto_unregister_lskcipher(struct lskcipher_alg *alg)
{
	crypto_unregister_lskcipher(alg);
}

__rust_helper int rust_helper_crypto_register_skcipher(struct skcipher_alg *alg)
{
	return crypto_register_skcipher(alg);
}

__rust_helper int rust_helper_crypto_register_skciphers(struct skcipher_alg *algs,
						       int count)
{
	return crypto_register_skciphers(algs, count);
}

__rust_helper void rust_helper_crypto_unregister_skciphers(struct skcipher_alg *algs,
						   int count)
{
	crypto_unregister_skciphers(algs, count);
}

__rust_helper int rust_helper_crypto_register_aeads(struct aead_alg *algs, int count)
{
	return crypto_register_aeads(algs, count);
}

__rust_helper void rust_helper_lskcipher_set_name(struct lskcipher_alg *alg,
						  const char *name)
{
	strscpy(alg->co.base.cra_name, name, CRYPTO_MAX_ALG_NAME);
}

__rust_helper void rust_helper_lskcipher_set_driver_name(struct lskcipher_alg *alg,
							 const char *name)
{
	strscpy(alg->co.base.cra_driver_name, name, CRYPTO_MAX_ALG_NAME);
}

__rust_helper void rust_helper_arc4_obsolete_warn(void)
{
	pr_warn_ratelimited("\"%s\" (%ld) uses obsolete ecb(arc4) skcipher\n",
			    current->comm, (unsigned long)current->pid);
}

/*
 * AES module crate helpers.  The mode functions and the scatterlist walk
 * primitives are either exported library symbols (aes_*_prep/update/final,
 * memcpy_*_sglist) or static inline helpers (scatterwalk_*, sg_virt,
 * crypto_*_ctx/reqtfm), which bindgen does not emit, so each inline used by
 * rust/kernel/crypto/aes.rs gets a one-line forwarding wrapper here.
 */
__rust_helper void *rust_helper_crypto_skcipher_ctx(struct crypto_skcipher *tfm)
{
	return crypto_skcipher_ctx(tfm);
}

__rust_helper struct crypto_skcipher *
rust_helper_crypto_skcipher_reqtfm(struct skcipher_request *req)
{
	return crypto_skcipher_reqtfm(req);
}

__rust_helper void *rust_helper_crypto_aead_ctx(struct crypto_aead *tfm)
{
	return crypto_aead_ctx(tfm);
}

__rust_helper struct crypto_aead *
rust_helper_crypto_aead_reqtfm(struct aead_request *req)
{
	return crypto_aead_reqtfm(req);
}

__rust_helper unsigned int
rust_helper_crypto_aead_authsize(struct crypto_aead *tfm)
{
	return crypto_aead_authsize(tfm);
}

__rust_helper void rust_helper_aes_cmac_init(struct aes_cmac_ctx *ctx,
					     const struct aes_cmac_key *key)
{
	aes_cmac_init(ctx, key);
}

__rust_helper void rust_helper_aes_cmac(const struct aes_cmac_key *key,
					const u8 *data, size_t len, u8 *out)
{
	aes_cmac(key, data, len, out);
}

__rust_helper void rust_helper_aes_cbcmac_init(struct aes_cbcmac_ctx *ctx,
					       const struct aes_enckey *key)
{
	aes_cbcmac_init(ctx, key);
}

__rust_helper void rust_helper_scatterwalk_start(struct scatter_walk *walk,
						 struct scatterlist *sg)
{
	scatterwalk_start(walk, sg);
}

__rust_helper void
rust_helper_scatterwalk_start_at_pos(struct scatter_walk *walk,
				     struct scatterlist *sg, unsigned int pos)
{
	scatterwalk_start_at_pos(walk, sg, pos);
}

__rust_helper unsigned int
rust_helper_scatterwalk_clamp(struct scatter_walk *walk, unsigned int nbytes)
{
	return scatterwalk_clamp(walk, nbytes);
}

__rust_helper void rust_helper_scatterwalk_map(struct scatter_walk *walk)
{
	scatterwalk_map(walk);
}

__rust_helper void rust_helper_scatterwalk_unmap(struct scatter_walk *walk)
{
	scatterwalk_unmap(walk);
}

__rust_helper void rust_helper_scatterwalk_advance(struct scatter_walk *walk,
						   unsigned int nbytes)
{
	scatterwalk_advance(walk, nbytes);
}

__rust_helper void rust_helper_scatterwalk_done_dst(struct scatter_walk *walk,
						    unsigned int nbytes)
{
	scatterwalk_done_dst(walk, nbytes);
}

__rust_helper void rust_helper_scatterwalk_done_src(struct scatter_walk *walk,
						    unsigned int nbytes)
{
	scatterwalk_done_src(walk, nbytes);
}

__rust_helper unsigned int
rust_helper_scatterwalk_next(struct scatter_walk *walk, unsigned int total)
{
	return scatterwalk_next(walk, total);
}

__rust_helper void rust_helper_scatterwalk_map_and_copy(void *buf,
							struct scatterlist *sg,
							unsigned int start,
							unsigned int nbytes,
							int out)
{
	scatterwalk_map_and_copy(buf, sg, start, nbytes, out);
}

__rust_helper void *rust_helper_sg_virt(struct scatterlist *sg)
{
	return sg_virt(sg);
}

__rust_helper void *rust_helper_scatterwalk_addr(struct scatter_walk *walk)
{
	return walk->addr;
}

/*
 * The aes_encrypt()/aes_ecb_encrypt() family takes the key through the
 * aes_encrypt_arg transparent union (include/crypto/aes.h), which bindgen
 * models as a Rust union. These one-line wrappers keep the union handling in
 * C, where the transparent conversion is implicit, and give the Rust side a
 * plain pointer signature.
 */
__rust_helper void rust_helper_aes_encrypt_blk(const struct aes_key *key,
					       u8 *out, const u8 *in)
{
	aes_encrypt(key, out, in);
}

__rust_helper void rust_helper_aes_decrypt_blk(const struct aes_key *key,
					       u8 *out, const u8 *in)
{
	aes_decrypt(key, out, in);
}

__rust_helper struct page *rust_helper_sg_page(struct scatterlist *sg)
{
	return sg_page(sg);
}

__rust_helper void rust_helper_memzero_explicit(void *p, size_t n)
{
	memzero_explicit(p, n);
}

/*
 * aes_encrypt/aes_cbc_encrypt/aes_cbc_cts_encrypt/aes_ctr/aes_xctr and
 * aes_ecb_encrypt take a transparent union (aes_encrypt_arg) by value, which
 * bindgen emits as a by-value union. Wrap them so the Rust side passes the
 * plain member pointer, exactly like the C module does.
 */
__rust_helper void rust_helper_aes_ecb_encrypt_blk(u8 *dst, const u8 *src, size_t len,
					     const struct aes_key *key)
{
	aes_ecb_encrypt(dst, src, len, key);
}

__rust_helper void rust_helper_aes_cbc_encrypt_blk(u8 *dst, const u8 *src, size_t len,
					      u8 *iv, const struct aes_key *key)
{
	aes_cbc_encrypt(dst, src, len, iv, key);
}

__rust_helper void rust_helper_aes_cbc_cts_encrypt_blk(u8 *dst, const u8 *src, size_t len,
						  u8 *iv, const struct aes_key *key)
{
	aes_cbc_cts_encrypt(dst, src, len, iv, key);
}

__rust_helper void rust_helper_aes_ctr_blk(u8 *dst, const u8 *src, size_t len,
				      u8 *ctr, const struct aes_enckey *key)
{
	aes_ctr(dst, src, len, ctr, key);
}

__rust_helper void rust_helper_aes_xctr_blk(u8 *dst, const u8 *src, size_t len,
				       u64 *ctr, const u8 *iv,
				       const struct aes_enckey *key)
{
	aes_xctr(dst, src, len, ctr, iv, key);
}

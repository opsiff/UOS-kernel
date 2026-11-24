// SPDX-License-Identifier: GPL-2.0

#include <linux/sched.h>
#include <linux/string.h>

#include <crypto/algapi.h>
#include <crypto/hash.h>
#include <crypto/internal/aead.h>
#include <crypto/internal/hash.h>
#include <crypto/internal/skcipher.h>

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

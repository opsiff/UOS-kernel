// SPDX-License-Identifier: GPL-2.0
/*
 * base64 encoding, lifted from fs/crypto/fname.c.
 */

#ifndef _LINUX_BASE64_H
#define _LINUX_BASE64_H

#include <linux/types.h>

enum base64_variant {
	BASE64_STD,       /* RFC 4648 (standard) */
	BASE64_URLSAFE,   /* RFC 4648 (base64url) */
	BASE64_IMAP,      /* RFC 3501 */
};

#define BASE64_CHARS(nbytes)   DIV_ROUND_UP((nbytes) * 4, 3)

int base64_encode(const u8 *src, int len, char *dst, bool padding, enum base64_variant variant);
int base64_decode(const char *src, int len, u8 *dst, bool padding, enum base64_variant variant);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/base64.rs and lib/base64.c forwards through these symbols.
 * Remove together with the forwarders and the transition-symbols.md
 * entries.
 */
#ifdef CONFIG_RUST
int base64_encode_rs(const u8 *src, int srclen, char *dst, bool padding,
		     enum base64_variant variant);
int base64_decode_rs(const char *src, int srclen, u8 *dst, bool padding,
		     enum base64_variant variant);
#endif /* CONFIG_RUST */

#endif /* _LINUX_BASE64_H */

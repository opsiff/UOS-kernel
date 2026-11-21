/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace stand-in for the isalnum() atari.c uses. The kernel ctype casts
 * to unsigned char and looks up the lib/ctype.c table, which marks ASCII
 * alphanumerics plus the Latin-1 letters 0xc0-0xd6, 0xd8-0xf6 and 0xf8-0xff;
 * bytes 0x80-0xbf are 0. Same semantics here.
 */
#ifndef ATARI_ORACLE_CTYPE_H
#define ATARI_ORACLE_CTYPE_H

static inline int isalnum(int c)
{
	unsigned char x = (unsigned char)c;

	return (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') ||
	       (x >= '0' && x <= '9') ||
	       (x >= 0xc0 && x <= 0xd6) || (x >= 0xd8 && x <= 0xf6) ||
	       (x >= 0xf8 && x <= 0xff);
}

#endif /* ATARI_ORACLE_CTYPE_H */

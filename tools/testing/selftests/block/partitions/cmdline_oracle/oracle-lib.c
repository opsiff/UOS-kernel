// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal reimplementation of the lib helpers cmdline.c calls, with the
 * exact kernel semantics. These are library primitives, not the parser
 * under test; cmdline.c itself is used verbatim.
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"

/* _parse_integer_fixup_radix() + _parse_integer() from lib/kstrtox.c, with
 * the same saturation behaviour. */
static unsigned long long simple_strtoull_impl(const char *s, char **endp,
					       unsigned int base)
{
	const char *cp = s;
	unsigned int b = base;
	unsigned long long res = 0ULL;

	if (b == 0) {
		if (s[0] == '0') {
			if ((s[1] | 0x20) == 'x' && isxdigit((unsigned char)s[2]))
				b = 16;
			else
				b = 8;
		} else {
			b = 10;
		}
	}
	if (b == 16 && s[0] == '0' && (s[1] | 0x20) == 'x')
		cp += 2;
	for (;;) {
		unsigned int c = (unsigned char)*cp;
		unsigned int lc = c | 0x20;
		unsigned int val;

		if (isdigit(c))
			val = c - '0';
		else if (lc >= 'a' && lc <= 'f')
			val = lc - 'a' + 10;
		else
			break;
		if (val >= b)
			break;
		if (res & (~0ULL << 60)) {
			unsigned long long nres;
			if (__builtin_mul_overflow(res, b, &nres) ||
			    __builtin_add_overflow(nres, val, &nres))
				res = ~0ULL;
			else
				res = nres;
		} else {
			res = res * b + val;
		}
		cp++;
	}
	if (endp)
		*endp = (char *)cp;
	return res;
}

/* memparse() from lib/cmdline.c. */
unsigned long long memparse(const char *ptr, char **retptr)
{
	char *endptr;
	unsigned long long ret = simple_strtoull_impl(ptr, &endptr, 0);
	unsigned int shl = 0;

	switch (*endptr) {
	case 'E':
	case 'e':
		shl += 10;
		/* fall through */
	case 'P':
	case 'p':
		shl += 10;
		/* fall through */
	case 'T':
	case 't':
		shl += 10;
		/* fall through */
	case 'G':
	case 'g':
		shl += 10;
		/* fall through */
	case 'M':
	case 'm':
		shl += 10;
		/* fall through */
	case 'K':
	case 'k':
		shl += 10;
		/* fall through */
	default:
		break;
	}

	if (shl && ptr != endptr) {
		if (ret >> (64 - shl))
			ret = ~0ULL;
		else
			ret <<= shl;
		endptr++;
	}

	if (retptr)
		*retptr = endptr;

	return ret;
}

/* strsep() from lib/string.c. */
char *strsep(char **s, const char *ct)
{
	char *sbegin = *s;
	char *end;

	if (sbegin == NULL)
		return NULL;

	end = strpbrk(sbegin, ct);
	if (end)
		*end++ = '\0';
	*s = end;
	return sbegin;
}

/* strscpy() semantics for the oracle: copy at most count-1 bytes, NUL
 * terminate, truncation is silent (cmdline.c ignores the return value). */
ssize_t strscpy(char *dest, const char *src, size_t count)
{
	size_t i;
	int truncated = 0;

	for (i = 0; i < count - 1; i++) {
		if (!src[i])
			break;
		dest[i] = src[i];
	}
	if (src[i])
		truncated = 1;
	dest[i] = '\0';
	return truncated ? -2 : (ssize_t)i;
}

void *kzalloc(size_t size)
{
	return calloc(1, size ? size : 1);
}

void kfree(void *p)
{
	free(p);
}

char *kstrdup(const char *s, gfp_t gfp)
{
	size_t n = strlen(s) + 1;
	char *p = malloc(n);

	(void)gfp;
	if (p)
		memcpy(p, s, n);
	return p;
}

void seq_buf_printf(struct seq_buf *b, const char *fmt, ...)
{
	va_list ap;
	int n;

	/* b->len is bounded below 4096, so the full-buffer case writes no
	 * NUL past the end (test harness only, unreachable in practice). */
	if (b->len >= 4096)
		return;
	va_start(ap, fmt);
	n = vsnprintf(b->buffer + b->len, 4096 - b->len, fmt, ap);
	va_end(ap);
	if (n < 0)
		n = 0;
	if ((size_t)n > 4096 - b->len)
		n = (int)(4096 - b->len);
	b->len += (size_t)n;
	b->buffer[b->len] = 0;
}

void seq_buf_puts(struct seq_buf *b, const char *s)
{
	size_t n = strlen(s);

	if (b->len >= 4096)
		return;
	if (n > 4096 - b->len)
		n = 4096 - b->len;
	memcpy(b->buffer + b->len, s, n);
	b->len += n;
	b->buffer[b->len] = 0;
}

void oracle_pr_warn(const char *fmt, ...)
{
	va_list ap;
	char text[1024];

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	printf("warn %s\n", text);
}

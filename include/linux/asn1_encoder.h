/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef _LINUX_ASN1_ENCODER_H
#define _LINUX_ASN1_ENCODER_H

#include <linux/types.h>
#include <linux/asn1.h>
#include <linux/asn1_ber_bytecode.h>

#define asn1_oid_len(oid) (sizeof(oid)/sizeof(u32))
unsigned char *
asn1_encode_integer(unsigned char *data, const unsigned char *end_data,
		    s64 integer);
unsigned char *
asn1_encode_oid(unsigned char *data, const unsigned char *end_data,
		u32 oid[], int oid_len);
unsigned char *
asn1_encode_tag(unsigned char *data, const unsigned char *end_data,
		u32 tag, const unsigned char *string, int len);
unsigned char *
asn1_encode_octet_string(unsigned char *data,
			 const unsigned char *end_data,
			 const unsigned char *string, u32 len);
unsigned char *
asn1_encode_sequence(unsigned char *data, const unsigned char *end_data,
		     const unsigned char *seq, int len);
unsigned char *
asn1_encode_boolean(unsigned char *data, const unsigned char *end_data,
		    bool val);

#ifdef CONFIG_RUST
/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/asn1_encoder.rs; the declarations stay here so
 * lib/asn1_encoder.c keeps the C ABI and the exports in one place
 * (include/linux/lwq.h does the same).  All six exports are GPL-only, so
 * the end state is whole-file deletion; see the removal path in the module
 * docs of rust/kernel/asn1_encoder.rs.
 */
unsigned char *
asn1_encode_integer_rs(unsigned char *data, const unsigned char *end_data,
		       s64 integer);
unsigned char *
asn1_encode_oid_rs(unsigned char *data, const unsigned char *end_data,
		   u32 oid[], int oid_len);
unsigned char *
asn1_encode_tag_rs(unsigned char *data, const unsigned char *end_data,
		   u32 tag, const unsigned char *string, int len);
unsigned char *
asn1_encode_octet_string_rs(unsigned char *data,
			    const unsigned char *end_data,
			    const unsigned char *string, u32 len);
unsigned char *
asn1_encode_sequence_rs(unsigned char *data, const unsigned char *end_data,
			const unsigned char *seq, int len);
unsigned char *
asn1_encode_boolean_rs(unsigned char *data, const unsigned char *end_data,
		       bool val);
#endif /* CONFIG_RUST */

#endif

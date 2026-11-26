/* SPDX-License-Identifier: GPL-2.0-or-later */
/* ASN.1 decoder
 *
 * Copyright (C) 2012 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */

#ifndef _LINUX_ASN1_DECODER_H
#define _LINUX_ASN1_DECODER_H

#include <linux/asn1.h>
#include <linux/types.h>

struct asn1_decoder;

extern int asn1_ber_decoder(const struct asn1_decoder *decoder,
			    void *context,
			    const unsigned char *data,
			    size_t datalen);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/asn1_decoder.rs and lib/asn1_decoder.c forwards through this
 * symbol.  Remove together with the forwarder and the transition-symbols.md
 * entry.
 */
#ifdef CONFIG_RUST
int asn1_ber_decoder_rs(const struct asn1_decoder *decoder, void *context,
			const unsigned char *data, size_t datalen);
#endif /* CONFIG_RUST */

#endif /* _LINUX_ASN1_DECODER_H */

/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Model of dasd_information2_t for the differential oracle. The real struct
 * carries cu_type/dev_type as bitfields whose byte order flips between
 * big-endian s390 and this host; ibm.c only ever reads the semantic values
 * through the compiler, so the model stores plain values instead of the
 * layout. 'next_byte' stands for the byte strcmp(info->type, "ECKD") reads
 * right after type[3]; ibm_rust_shim.c copies that same byte for the Rust
 * side.
 */
#ifndef DASD_H
#define DASD_H

typedef struct dasd_information2_t {
	unsigned int cu_type;
	unsigned int dev_type;
	unsigned int label_block;
	unsigned int format;
	char type[4];
	unsigned char next_byte;
} dasd_information2_t;

#define DASD_FORMAT_NONE 0
#define DASD_FORMAT_LDL  1
#define DASD_FORMAT_CDL  2

#endif

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* mpi.h  -  Multi Precision Integers
 *	Copyright (C) 1994, 1996, 1998, 1999,
 *                    2000, 2001 Free Software Foundation, Inc.
 *
 * This file is part of GNUPG.
 *
 * Note: This code is heavily based on the GNU MP Library.
 *	 Actually it's the same code with only minor changes in the
 *	 way the data is stored; this is to support the abstraction
 *	 of an optional secure memory allocation which may be used
 *	 to avoid revealing of sensitive data due to paging etc.
 *	 The GNU MP Library itself is published under the LGPL;
 *	 however I decided to publish this code under the plain GPL.
 */

#ifndef G10_MPI_H
#define G10_MPI_H

#include <linux/types.h>
#include <linux/scatterlist.h>

#define BYTES_PER_MPI_LIMB	(BITS_PER_LONG / 8)
#define BITS_PER_MPI_LIMB	BITS_PER_LONG

typedef unsigned long int mpi_limb_t;
typedef signed long int mpi_limb_signed_t;

struct gcry_mpi {
	int alloced;		/* array size (# of allocated limbs) */
	int nlimbs;		/* number of valid limbs */
	int nbits;		/* the real number of valid bits (info only) */
	int sign;		/* indicates a negative number */
	unsigned flags;		/* bit 0: array must be allocated in secure memory space */
	/* bit 1: not used */
	/* bit 2: the limb is a pointer to some m_alloced data */
	mpi_limb_t *d;		/* array with the limbs */
};

typedef struct gcry_mpi *MPI;

#define mpi_get_nlimbs(a)     ((a)->nlimbs)

/*-- mpiutil.c --*/
MPI mpi_alloc(unsigned nlimbs);
void mpi_free(MPI a);
int mpi_resize(MPI a, unsigned nlimbs);

MPI mpi_copy(MPI a);

/*
 * Transitional: with CONFIG_RUST the implementations live in
 * rust/kernel/mpi/ (mpiutil.rs for this file) and the C file forwards
 * to these entry points.  With CONFIG_RUST=n the C implementations are
 * used instead.  One block per source file: the sibling mpi-*.c files
 * of the D16 window add their own blocks next to their own sections,
 * so the six files merge as separate hunks.
 */
#ifdef CONFIG_RUST
MPI mpi_alloc_rs(unsigned nlimbs);
void mpi_free_rs(MPI a);
int mpi_resize_rs(MPI a, unsigned nlimbs);
MPI mpi_copy_rs(MPI a);
mpi_limb_t *mpi_alloc_limb_space_rs(unsigned nlimbs);
void mpi_free_limb_space_rs(mpi_limb_t *a);
void mpi_assign_limb_space_rs(MPI a, mpi_limb_t *ap, unsigned nlimbs);
#endif

/*-- mpicoder.c --*/
MPI mpi_read_raw_data(const void *xbuffer, size_t nbytes);
MPI mpi_read_from_buffer(const void *buffer, unsigned *ret_nread);
MPI mpi_read_raw_from_sgl(struct scatterlist *sgl, unsigned int len);
void *mpi_get_buffer(MPI a, unsigned *nbytes, int *sign);
int mpi_read_buffer(MPI a, uint8_t *buf, unsigned buf_len, unsigned *nbytes,
		    int *sign);
int mpi_write_to_sgl(MPI a, struct scatterlist *sg, unsigned nbytes,
		     int *sign);

/*
 * Transitional: with CONFIG_RUST the implementations live in
 * rust/kernel/mpi/mpicoder.rs and the C file forwards to these entry
 * points.  With CONFIG_RUST=n the C implementations are used instead.
 */
#ifdef CONFIG_RUST
MPI mpi_read_raw_data_rs(const void *xbuffer, size_t nbytes);
MPI mpi_read_from_buffer_rs(const void *buffer, unsigned int *ret_nread);
MPI mpi_read_raw_from_sgl_rs(struct scatterlist *sgl, unsigned int len);
void *mpi_get_buffer_rs(MPI a, unsigned int *nbytes, int *sign);
int mpi_read_buffer_rs(MPI a, uint8_t *buf, unsigned int buf_len,
		       unsigned int *nbytes, int *sign);
int mpi_write_to_sgl_rs(MPI a, struct scatterlist *sg, unsigned int nbytes,
			int *sign);
#endif

/*-- mpi-mod.c --*/
int mpi_mod(MPI rem, MPI dividend, MPI divisor);

/*-- mpi-pow.c --*/
int mpi_powm(MPI res, MPI base, MPI exp, MPI mod);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/mpi/mpi_pow.rs and the C file forwards to this entry
 * point.  With CONFIG_RUST=n the C implementation is used instead.
 */
#ifdef CONFIG_RUST
int mpi_powm_rs(MPI res, MPI base, MPI exp, MPI mod);
#endif

/*-- mpi-cmp.c --*/
int mpi_cmp_ui(MPI u, ulong v);
int mpi_cmp(MPI u, MPI v);
#ifdef CONFIG_RUST
int mpi_cmp_ui_rs(MPI u, unsigned long v);
int mpi_cmp_rs(MPI u, MPI v);
#endif

/*-- mpi-sub-ui.c --*/
int mpi_sub_ui(MPI w, MPI u, unsigned long vval);

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/mpi/mpi_sub_ui.rs and the C file forwards to this entry
 * point.  With CONFIG_RUST=n the C implementation is used instead.
 */
#ifdef CONFIG_RUST
int mpi_sub_ui_rs(MPI w, MPI u, unsigned long vval);
#endif

/*-- mpi-bit.c --*/
void mpi_normalize(MPI a);
unsigned mpi_get_nbits(MPI a);
int mpi_test_bit(MPI a, unsigned int n);
int mpi_set_bit(MPI a, unsigned int n);
int mpi_rshift(MPI x, MPI a, unsigned int n);

#ifdef CONFIG_RUST
unsigned mpi_get_nbits_rs(MPI a);
int mpi_test_bit_rs(MPI a, unsigned int n);
int mpi_set_bit_rs(MPI a, unsigned int n);
int mpi_rshift_rs(MPI x, MPI a, unsigned int n);
#endif

/*-- mpi-add.c --*/
int mpi_add(MPI w, MPI u, MPI v);
int mpi_sub(MPI w, MPI u, MPI v);
int mpi_addm(MPI w, MPI u, MPI v, MPI m);
int mpi_subm(MPI w, MPI u, MPI v, MPI m);
#ifdef CONFIG_RUST
int mpi_add_rs(MPI w, MPI u, MPI v);
int mpi_sub_rs(MPI w, MPI u, MPI v);
int mpi_addm_rs(MPI w, MPI u, MPI v, MPI m);
int mpi_subm_rs(MPI w, MPI u, MPI v, MPI m);
#endif

/*-- mpi-mul.c --*/
int mpi_mul(MPI w, MPI u, MPI v);
int mpi_mulm(MPI w, MPI u, MPI v, MPI m);
#ifdef CONFIG_RUST
int mpi_mul_rs(MPI w, MPI u, MPI v);
int mpi_mulm_rs(MPI w, MPI u, MPI v, MPI m);
#endif

/*-- mpi-div.c --*/
int mpi_tdiv_r(MPI rem, MPI num, MPI den);
int mpi_fdiv_r(MPI rem, MPI dividend, MPI divisor);

/* inline functions */

/**
 * mpi_get_size() - returns max size required to store the number
 *
 * @a:	A multi precision integer for which we want to allocate a buffer
 *
 * Return: size required to store the number
 */
static inline unsigned int mpi_get_size(MPI a)
{
	return a->nlimbs * BYTES_PER_MPI_LIMB;
}
#endif /*G10_MPI_H */

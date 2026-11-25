// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust mpi-mul and mpi-pow implementations
 * (rust/kernel/mpi/mpi_mul.rs and mpi_pow.rs).
 *
 * mpihelp_mul() is the multiplication dispatcher of the MPI library
 * (declared in lib/crypto/mpi/mpi-internal.h, defined in mpih-mul.c,
 * including the Karatsuba recursion), and mpihelp_lshift(),
 * mpihelp_divrem(), mpih_sqr_n_basecase(), mpih_sqr_n(),
 * mpihelp_mul_karatsuba_case() and mpihelp_release_karatsuba_ctx() are
 * the other mpih-*.c internals mpi-pow.c uses; none of them is
 * exported, so the Rust ports reach them through this helper, the same
 * shape the other rust/helpers bridge files use for non-exported
 * internals.  The karatsuba_ctx parameter of the last two is passed as
 * an opaque void pointer: the struct is declared in mpi-internal.h,
 * which bindgen does not see, so the Rust side mirrors its layout and
 * this file casts it back.
 *
 * mpi-internal.h is a source-directory header, included with a relative
 * path (the rust/helpers/proc.c shape).  It also defines the
 * assert/log_debug/log_bug macros and the MPN_* / UDIV_* helpers of the
 * other MPI translation units; they are #undef'd right after the include
 * so they do not leak into the rest of the helpers translation unit.
 *
 * The signature spells the mpi-internal.h typedefs out as their
 * underlying types (mpi_ptr_t = mpi_limb_t *, mpi_size_t = int,
 * mpi_limb_t = unsigned long, the linux/mpi.h definition), so bindgen
 * emits plain c_ulong / c_int parameters and no mpi-internal.h typedef
 * has to cross into the bindings.  The equivalence holds on both LP64
 * and ILP32 because BITS_PER_MPI_LIMB is BITS_PER_LONG by definition.
 */

#include "../../lib/crypto/mpi/mpi-internal.h"
#undef assert
#undef log_debug
#undef log_bug
#undef MPN_COPY
#undef MPN_COPY_DECR
#undef MPN_ZERO
#undef MPN_NORMALIZE
#undef MPN_MUL_N_RECURSE
#undef UDIV_QRNND_PREINV

__rust_helper int rust_helper_mpihelp_mul(unsigned long *prodp,
					  unsigned long *up, int usize,
					  unsigned long *vp, int vsize,
					  unsigned long *result)
{
	return mpihelp_mul(prodp, up, usize, vp, vsize, result);
}

__rust_helper unsigned long rust_helper_mpihelp_lshift(unsigned long *wp,
						       unsigned long *up,
						       int usize,
						       unsigned int cnt)
{
	return mpihelp_lshift(wp, up, usize, cnt);
}

__rust_helper unsigned long rust_helper_mpihelp_divrem(unsigned long *qp,
						       int qextra_limbs,
						       unsigned long *np,
						       int nsize,
						       unsigned long *dp,
						       int dsize)
{
	return mpihelp_divrem(qp, qextra_limbs, np, nsize, dp, dsize);
}

__rust_helper void rust_helper_mpih_sqr_n_basecase(unsigned long *prodp,
						   unsigned long *up,
						   int size)
{
	mpih_sqr_n_basecase(prodp, up, size);
}

__rust_helper void rust_helper_mpih_sqr_n(unsigned long *prodp,
					  unsigned long *up, int size,
					  unsigned long *tspace)
{
	mpih_sqr_n(prodp, up, size, tspace);
}

__rust_helper int rust_helper_mpihelp_mul_karatsuba_case(unsigned long *prodp,
							 unsigned long *up,
							 int usize,
							 unsigned long *vp,
							 int vsize,
							 void *ctx)
{
	return mpihelp_mul_karatsuba_case(prodp, up, usize, vp, vsize,
					  (struct karatsuba_ctx *)ctx);
}

__rust_helper void rust_helper_mpihelp_release_karatsuba_ctx(void *ctx)
{
	mpihelp_release_karatsuba_ctx((struct karatsuba_ctx *)ctx);
}

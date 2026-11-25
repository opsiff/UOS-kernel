// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust mpi-mul implementation (rust/kernel/mpi_mul.rs).
 *
 * mpihelp_mul() is the multiplication dispatcher of the MPI library
 * (declared in lib/crypto/mpi/mpi-internal.h, defined in mpih-mul.c,
 * including the Karatsuba recursion); it is not exported, so the Rust
 * mpi_mul() port reaches it through this helper, the same shape the
 * other rust/helpers bridge files use for non-exported internals.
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

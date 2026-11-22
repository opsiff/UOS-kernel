// SPDX-License-Identifier: GPL-2.0

#include <linux/hugetlb.h>

/*
 * The helpers below are needed only while CONFIG_HUGETLBFS is enabled: the
 * hstate storage, default_hstate_idx and hugetlb_lock live in mm/hugetlb.c,
 * which is built from obj-$(CONFIG_HUGETLBFS). helpers.c includes this file
 * unconditionally and helpers.o is always linked into vmlinux, so without
 * the guard a CONFIG_HUGETLBFS=n kernel would fail to link (same shape as
 * gpu.c and drm.c).
 */
#ifdef CONFIG_HUGETLBFS

/*
 * The struct hstate layout is not in the bindings (linux/hugetlb.h is not in
 * the allowlist), so the four field accessors erase the pointer to void *.
 * mm/hugetlb_sysctl_rust.rs never touches the fields itself.
 */
__rust_helper void *rust_helper_default_hstate(void)
{
	return &default_hstate;
}

__rust_helper unsigned long rust_helper_hstate_max_huge_pages(void *h)
{
	return ((struct hstate *)h)->max_huge_pages;
}

__rust_helper unsigned long rust_helper_hstate_nr_overcommit_huge_pages(void *h)
{
	return ((struct hstate *)h)->nr_overcommit_huge_pages;
}

__rust_helper void rust_helper_hstate_set_nr_overcommit_huge_pages(void *h,
								  unsigned long v)
{
	spin_lock_irq(&hugetlb_lock);
	((struct hstate *)h)->nr_overcommit_huge_pages = v;
	spin_unlock_irq(&hugetlb_lock);
}

__rust_helper bool rust_helper_hugepages_supported(void)
{
	return hugepages_supported();
}

/*
 * mm/hugetlb_internal.h:19-22 defines hstate_is_gigantic_no_runtime(); the
 * internal header is not reachable from rust/helpers, so the inline body is
 * repeated here unchanged.
 */
__rust_helper bool rust_helper_hstate_is_gigantic_no_runtime(void *h)
{
	struct hstate *hs = h;

	return hstate_is_gigantic(hs) && !gigantic_page_runtime_supported();
}

#endif /* CONFIG_HUGETLBFS */

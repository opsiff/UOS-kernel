/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUnit internal header for the test-managed platform device helpers
 *
 * Header for the KUnit-managed platform device and driver helpers.
 */

#ifndef _KUNIT_PLATFORM_IMPL_H
#define _KUNIT_PLATFORM_IMPL_H

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/kunit_platform.rs and lib/kunit/platform.c forwards through
 * these symbols.  Remove together with the forwarders.
 */
#ifdef CONFIG_RUST
struct platform_device *
kunit_platform_device_alloc_rs(struct kunit *test, const char *name, int id);
int kunit_platform_device_add_rs(struct kunit *test,
				 struct platform_device *pdev);
struct platform_device *
kunit_platform_device_register_full_rs(struct kunit *test,
				       const struct platform_device_info *pdevinfo);
void kunit_platform_device_unregister_rs(struct kunit *test,
					 struct platform_device *pdev);
int kunit_platform_device_prepare_wait_for_probe_rs(struct kunit *test,
						    struct platform_device *pdev,
						    struct completion *x);
int kunit_platform_driver_register_rs(struct kunit *test,
				      struct platform_driver *drv,
				      struct module *owner,
				      const char *mod_name);
#endif

#endif /* _KUNIT_PLATFORM_IMPL_H */

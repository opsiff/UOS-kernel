/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KUnit internal header for firmware node helpers
 *
 * Header for the KUnit-managed software node helpers.
 *
 * Copyright (C) Qualcomm Technologies, Inc. and/or its subsidiaries
 */

#ifndef _KUNIT_FWNODE_IMPL_H
#define _KUNIT_FWNODE_IMPL_H

/*
 * Transitional: with CONFIG_RUST the implementation lives in
 * rust/kernel/kunit_fwnode.rs and lib/kunit/fwnode.c forwards through these
 * symbols.  Remove together with the forwarders.
 */
#ifdef CONFIG_RUST
struct fwnode_handle *
kunit_fwnode_create_software_node_rs(struct kunit *test,
				      const struct property_entry *properties,
				      const struct fwnode_handle *parent);
struct fwnode_handle *
kunit_software_node_register_rs(struct kunit *test,
				const struct software_node *node);
int kunit_software_node_register_node_group_rs(struct kunit *test,
					       const struct software_node *const *nodes);
int kunit_device_add_software_node_rs(struct kunit *test, struct device *dev,
				      const struct software_node *node);
#endif

#endif /* _KUNIT_FWNODE_IMPL_H */

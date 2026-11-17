// SPDX-License-Identifier: GPL-2.0

/*
 * Copyright (C) 2024 Google LLC.
 */

#include <linux/fs.h>
#include <linux/pagemap.h>

__rust_helper struct file *rust_helper_get_file(struct file *f)
{
	return get_file(f);
}

__rust_helper void rust_helper___iget(struct inode *inode)
{
	__iget(inode);
}

__rust_helper unsigned int rust_helper_inode_state_read(struct inode *inode)
{
	return inode_state_read(inode);
}

__rust_helper bool rust_helper_mapping_empty(const struct address_space *mapping)
{
	return mapping_empty(mapping);
}

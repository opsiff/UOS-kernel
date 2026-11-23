// SPDX-License-Identifier: GPL-2.0

#include <linux/rbtree.h>

__rust_helper struct rb_node *rust_helper_rb_add_cached(struct rb_node *node,
							struct rb_root_cached *tree,
							bool (*less)(struct rb_node *,
								     const struct rb_node *))
{
	return rb_add_cached(node, tree, less);
}

__rust_helper bool rust_helper_rb_add_linked(struct rb_node_linked *node,
					     struct rb_root_linked *tree,
					     bool (*less)(struct rb_node *,
							  const struct rb_node *))
{
	return rb_add_linked(node, tree, less);
}

__rust_helper void rust_helper_rb_clear_node(struct rb_node *node)
{
	RB_CLEAR_NODE(node);
}

__rust_helper bool rust_helper_rb_empty_node(const struct rb_node *node)
{
	return RB_EMPTY_NODE(node);
}

__rust_helper bool rust_helper_rb_empty_root(const struct rb_root *root)
{
	return RB_EMPTY_ROOT(root);
}

__rust_helper struct rb_node *rust_helper_rb_erase_cached(struct rb_node *node,
							  struct rb_root_cached *root)
{
	return rb_erase_cached(node, root);
}

__rust_helper void rust_helper_rb_link_node(struct rb_node *node,
					    struct rb_node *parent,
					    struct rb_node **rb_link)
{
	rb_link_node(node, parent, rb_link);
}

__rust_helper struct rb_node *rust_helper_rb_first(const struct rb_root *root)
{
	return rb_first(root);
}

__rust_helper struct rb_node *rust_helper_rb_last(const struct rb_root *root)
{
	return rb_last(root);
}

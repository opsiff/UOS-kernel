// SPDX-License-Identifier: GPL-2.0

/*
 * Helpers for the Rust interval tree implementation
 * (rust/kernel/interval_tree.rs).  rb_insert_augmented_cached() and
 * rb_erase_augmented_cached() are static inlines in rbtree_augmented.h and
 * take the per-tree augment callbacks, so this TU generates the
 * interval_tree augment callbacks and exposes out-of-line entry points with
 * the same shape rust/helpers/rbtree.c uses for the plain cached rbtree.
 * The interval logic itself (descent, subtree search, iteration) lives in
 * Rust; only the static-inline rb machinery is bridged here.
 */

#include <linux/interval_tree.h>
#include <linux/interval_tree_generic.h>
#include <linux/rbtree_augmented.h>

#define IT_LAST(node) ((node)->last)

RB_DECLARE_CALLBACKS_MAX(static, interval_tree_augment,
			 struct interval_tree_node, rb,
			 unsigned long, __subtree_last, IT_LAST)

/*
 * Deliberately not __rust_helper (__always_inline): the two functions pass
 * the address of the file-static interval_tree_augment callbacks above, and
 * clang rejects an always_inline function that references an
 * internal-linkage object with -Werror,-Wstatic-in-inline (M1 failure on
 * .100, clang-21, same shape as rust/helpers/fault_inject_usercopy.c).  They
 * stay out-of-line calls, which the interval-tree entry points accept.
 */
void rust_helper_interval_tree_rb_insert(struct rb_node *node,
					 struct rb_root_cached *root,
					 bool leftmost)
{
	rb_insert_augmented_cached(node, root, leftmost,
				   &interval_tree_augment);
}

void rust_helper_interval_tree_rb_erase(struct rb_node *node,
					struct rb_root_cached *root)
{
	rb_erase_augmented_cached(node, root, &interval_tree_augment);
}

// SPDX-License-Identifier: GPL-2.0
/*
 * KUnit tests for the percpu_ref reference counter.
 *
 * The suite exercises the public API in include/linux/percpu-refcount.h and
 * runs against the Rust implementation with CONFIG_RUST=y and against the
 * original C implementation with CONFIG_RUST=n, so both configurations must
 * produce the same observable behavior.  The warning paths are not exercised
 * here: WARN_ON_ONCE() and WARN_ONCE() would mark the KUnit test as failed.
 */
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/percpu-refcount.h>

#include <kunit/test.h>

static struct percpu_ref test_ref;
static DECLARE_COMPLETION(test_release_done);

static void test_release_cb(struct percpu_ref *ref)
{
	complete(&test_release_done);
}

static void percpu_ref_test_kill_releases(struct kunit *test)
{
	reinit_completion(&test_release_done);

	KUNIT_EXPECT_EQ(test,
			percpu_ref_init(&test_ref, test_release_cb, 0, GFP_KERNEL),
			0);
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_zero(&test_ref));

	percpu_ref_kill(&test_ref);

	/* The release runs from the switch RCU callback, so wait for it. */
	KUNIT_EXPECT_TRUE(test,
			  wait_for_completion_timeout(&test_release_done, HZ) > 0);
	KUNIT_EXPECT_TRUE(test, percpu_ref_is_zero(&test_ref));
	KUNIT_EXPECT_TRUE(test, percpu_ref_is_dying(&test_ref));

	percpu_ref_exit(&test_ref);
}

static void percpu_ref_test_init_dead_and_reinit(struct kunit *test)
{
	reinit_completion(&test_release_done);

	KUNIT_EXPECT_EQ(test,
			percpu_ref_init(&test_ref, test_release_cb,
					PERCPU_REF_INIT_DEAD, GFP_KERNEL),
			0);
	KUNIT_EXPECT_TRUE(test, percpu_ref_is_zero(&test_ref));

	/* Reinit resurrects the ref to percpu mode with one reference. */
	percpu_ref_reinit(&test_ref);
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_zero(&test_ref));
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_dying(&test_ref));

	percpu_ref_get(&test_ref);
	percpu_ref_put(&test_ref);

	percpu_ref_kill(&test_ref);
	KUNIT_EXPECT_TRUE(test,
			  wait_for_completion_timeout(&test_release_done, HZ) > 0);
	KUNIT_EXPECT_TRUE(test, percpu_ref_is_zero(&test_ref));

	percpu_ref_exit(&test_ref);
}

static void percpu_ref_test_atomic_switch_roundtrip(struct kunit *test)
{
	reinit_completion(&test_release_done);

	KUNIT_EXPECT_EQ(test,
			percpu_ref_init(&test_ref, test_release_cb,
					PERCPU_REF_INIT_ATOMIC, GFP_KERNEL),
			0);
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_zero(&test_ref));

	/* Switch to percpu mode and back to atomic with balanced refs. */
	percpu_ref_switch_to_percpu(&test_ref);
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_zero(&test_ref));

	percpu_ref_get(&test_ref);
	percpu_ref_put(&test_ref);

	percpu_ref_switch_to_atomic_sync(&test_ref);
	KUNIT_EXPECT_FALSE(test, percpu_ref_is_zero(&test_ref));

	/* Dropping the last ref releases directly in atomic mode. */
	percpu_ref_put(&test_ref);
	KUNIT_EXPECT_TRUE(test, percpu_ref_is_zero(&test_ref));
	KUNIT_EXPECT_TRUE(test, completion_done(&test_release_done));

	percpu_ref_exit(&test_ref);
}

static void percpu_ref_test_tryget_live_on_dead(struct kunit *test)
{
	reinit_completion(&test_release_done);

	KUNIT_EXPECT_EQ(test,
			percpu_ref_init(&test_ref, test_release_cb, 0, GFP_KERNEL),
			0);
	percpu_ref_kill(&test_ref);
	KUNIT_EXPECT_TRUE(test,
			  wait_for_completion_timeout(&test_release_done, HZ) > 0);

	KUNIT_EXPECT_FALSE(test, percpu_ref_tryget_live(&test_ref));

	percpu_ref_exit(&test_ref);
}

static struct kunit_case percpu_ref_test_cases[] = {
	KUNIT_CASE(percpu_ref_test_kill_releases),
	KUNIT_CASE(percpu_ref_test_init_dead_and_reinit),
	KUNIT_CASE(percpu_ref_test_atomic_switch_roundtrip),
	KUNIT_CASE(percpu_ref_test_tryget_live_on_dead),
	{}
};

static struct kunit_suite percpu_ref_test_suite = {
	.name = "percpu_ref",
	.test_cases = percpu_ref_test_cases,
};

kunit_test_suites(&percpu_ref_test_suite);

MODULE_DESCRIPTION("KUnit tests for the percpu_ref reference counter");
MODULE_LICENSE("GPL");

// SPDX-License-Identifier: GPL-2.0
/*
 * KUnit tests for the rcuref reference counter.
 *
 * The suite exercises the public API in include/linux/rcuref.h and runs
 * against the Rust slowpaths with CONFIG_RUST=y and against the original C
 * implementation with CONFIG_RUST=n, so both configurations must produce
 * the same observable behavior.  The warning paths of the slowpaths are not
 * exercised here: WARN_ONCE() would mark the KUnit test as failed, and they
 * are covered by the differential harness instead.
 */
#include <kunit/test.h>
#include <linux/rcuref.h>

static void rcuref_test_init_and_read(struct kunit *test)
{
	rcuref_t ref;

	rcuref_init(&ref, 1);
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 1U);
	KUNIT_EXPECT_FALSE(test, rcuref_is_dead(&ref));

	rcuref_init(&ref, 5);
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 5U);
	KUNIT_EXPECT_FALSE(test, rcuref_is_dead(&ref));
}

static void rcuref_test_get_put_lifecycle(struct kunit *test)
{
	rcuref_t ref;

	rcuref_init(&ref, 1);
	KUNIT_EXPECT_TRUE(test, rcuref_get(&ref));
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 2U);
	KUNIT_EXPECT_FALSE(test, rcuref_put(&ref));
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 1U);
	KUNIT_EXPECT_FALSE(test, rcuref_is_dead(&ref));

	/* The last put reports the release and marks the counter dead. */
	KUNIT_EXPECT_TRUE(test, rcuref_put(&ref));
	KUNIT_EXPECT_TRUE(test, rcuref_is_dead(&ref));
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 0U);
}

static void rcuref_test_get_after_dead(struct kunit *test)
{
	rcuref_t ref;

	rcuref_init(&ref, 1);
	KUNIT_EXPECT_TRUE(test, rcuref_put(&ref));

	/* A get on a dead counter fails and restores the DEAD marker. */
	KUNIT_EXPECT_FALSE(test, rcuref_get(&ref));
	KUNIT_EXPECT_EQ(test, rcuref_read(&ref), 0U);
	KUNIT_EXPECT_EQ(test, (unsigned int)atomic_read(&ref.refcnt),
			RCUREF_DEAD);
}

static void rcuref_test_saturated_put(struct kunit *test)
{
	rcuref_t ref;

	rcuref_init(&ref, 1);
	atomic_set(&ref.refcnt, RCUREF_SATURATED);

	/* A put on a saturated counter never reports the last reference and
	 * restores the saturation marker.
	 */
	KUNIT_EXPECT_FALSE(test, rcuref_put(&ref));
	KUNIT_EXPECT_EQ(test, (unsigned int)atomic_read(&ref.refcnt),
			RCUREF_SATURATED);
}

static struct kunit_case rcuref_test_cases[] = {
	KUNIT_CASE(rcuref_test_init_and_read),
	KUNIT_CASE(rcuref_test_get_put_lifecycle),
	KUNIT_CASE(rcuref_test_get_after_dead),
	KUNIT_CASE(rcuref_test_saturated_put),
	{}
};

static struct kunit_suite rcuref_test_suite = {
	.name = "rcuref",
	.test_cases = rcuref_test_cases,
};

kunit_test_suites(&rcuref_test_suite);

MODULE_DESCRIPTION("KUnit tests for the rcuref reference counter");
MODULE_LICENSE("GPL");

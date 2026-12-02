/*
 * This file provides wrappers with KASAN instrumentation for atomic operations.
 * To use this functionality an arch's atomic.h file needs to define all
 * atomic operations with arch_ prefix (e.g. arch_atomic_read()) and include
 * this file at the end. This file provides atomic_read() that forwards to
 * arch_atomic_read() for actual atomic operation.
 * Note: if an arch atomic operation is implemented by means of other atomic
 * operations (e.g. atomic_read()/atomic_cmpxchg() loop), then it needs to use
 * arch_ variants (i.e. arch_atomic_read()/arch_atomic_cmpxchg()) to avoid
 * double instrumentation.
 */

#ifndef _LINUX_ATOMIC_INSTRUMENTED_H
#define _LINUX_ATOMIC_INSTRUMENTED_H

#include <linux/build_bug.h>
#include <linux/kasan-checks.h>

static __always_inline int atomic_read(const atomic_t *v)
{
	kasan_check_read(v, sizeof(*v));
	return arch_atomic_read(v);
}

static __always_inline s64 atomic64_read(const atomic64_t *v)
{
	kasan_check_read(v, sizeof(*v));
	return arch_atomic64_read(v);
}

static __always_inline void atomic_set(atomic_t *v, int i)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_set(v, i);
}

static __always_inline void atomic64_set(atomic64_t *v, s64 i)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_set(v, i);
}

static __always_inline int atomic_xchg(atomic_t *v, int i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_xchg(v, i);
}

static __always_inline s64 atomic64_xchg(atomic64_t *v, s64 i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_xchg(v, i);
}

static __always_inline int atomic_cmpxchg(atomic_t *v, int old, int new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_cmpxchg(v, old, new);
}

static __always_inline s64 atomic64_cmpxchg(atomic64_t *v, s64 old, s64 new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_cmpxchg(v, old, new);
}

#ifdef arch_atomic_try_cmpxchg
#define atomic_try_cmpxchg atomic_try_cmpxchg
static __always_inline bool atomic_try_cmpxchg(atomic_t *v, int *old, int new)
{
	kasan_check_write(v, sizeof(*v));
	kasan_check_read(old, sizeof(*old));
	return arch_atomic_try_cmpxchg(v, old, new);
}
#endif

#ifdef arch_atomic64_try_cmpxchg
#define atomic64_try_cmpxchg atomic64_try_cmpxchg
static __always_inline bool atomic64_try_cmpxchg(atomic64_t *v, s64 *old, s64 new)
{
	kasan_check_write(v, sizeof(*v));
	kasan_check_read(old, sizeof(*old));
	return arch_atomic64_try_cmpxchg(v, old, new);
}
#endif

#ifdef arch_atomic_fetch_add_unless
#define atomic_fetch_add_unless atomic_fetch_add_unless
static __always_inline int atomic_fetch_add_unless(atomic_t *v, int a, int u)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_add_unless(v, a, u);
}
#endif

#ifdef arch_atomic64_fetch_add_unless
#define atomic64_fetch_add_unless atomic64_fetch_add_unless
static __always_inline s64 atomic64_fetch_add_unless(atomic64_t *v, s64 a, s64 u)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_add_unless(v, a, u);
}
#endif

#ifdef arch_atomic_inc
#define atomic_inc atomic_inc
static __always_inline void atomic_inc(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_inc(v);
}
#endif

#ifdef arch_atomic64_inc
#define atomic64_inc atomic64_inc
static __always_inline void atomic64_inc(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_inc(v);
}
#endif

#ifdef arch_atomic_dec
#define atomic_dec atomic_dec
static __always_inline void atomic_dec(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_dec(v);
}
#endif

#ifdef atch_atomic64_dec
#define atomic64_dec
static __always_inline void atomic64_dec(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_dec(v);
}
#endif

static __always_inline void atomic_add(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_add(i, v);
}

static __always_inline void atomic64_add(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_add(i, v);
}

static __always_inline void atomic_sub(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_sub(i, v);
}

static __always_inline void atomic64_sub(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_sub(i, v);
}

static __always_inline void atomic_and(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_and(i, v);
}

static __always_inline void atomic64_and(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_and(i, v);
}

static __always_inline void atomic_or(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_or(i, v);
}

static __always_inline void atomic64_or(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_or(i, v);
}

static __always_inline void atomic_xor(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic_xor(i, v);
}

static __always_inline void atomic64_xor(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	arch_atomic64_xor(i, v);
}

#ifdef arch_atomic_inc_return
#define atomic_inc_return atomic_inc_return
static __always_inline int atomic_inc_return(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_inc_return(v);
}
#endif

#ifdef arch_atomic64_in_return
#define atomic64_inc_return atomic64_inc_return
static __always_inline s64 atomic64_inc_return(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_inc_return(v);
}
#endif

#ifdef arch_atomic_dec_return
#define atomic_dec_return atomic_dec_return
static __always_inline int atomic_dec_return(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_dec_return(v);
}
#endif

#ifdef arch_atomic64_dec_return
#define atomic64_dec_return atomic64_dec_return
static __always_inline s64 atomic64_dec_return(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_dec_return(v);
}
#endif

#ifdef arch_atomic64_inc_not_zero
#define atomic64_inc_not_zero atomic64_inc_not_zero
static __always_inline bool atomic64_inc_not_zero(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_inc_not_zero(v);
}
#endif

#ifdef arch_atomic64_dec_if_positive
#define atomic64_dec_if_positive atomic64_dec_if_positive
static __always_inline s64 atomic64_dec_if_positive(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_dec_if_positive(v);
}
#endif

#ifdef arch_atomic_dec_and_test
#define atomic_dec_and_test atomic_dec_and_test
static __always_inline bool atomic_dec_and_test(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_dec_and_test(v);
}
#endif

#ifdef arch_atomic64_dec_and_test
#define atomic64_dec_and_test atomic64_dec_and_test
static __always_inline bool atomic64_dec_and_test(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_dec_and_test(v);
}
#endif

#ifdef arch_atomic_inc_and_test
#define atomic_inc_and_test atomic_inc_and_test
static __always_inline bool atomic_inc_and_test(atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_inc_and_test(v);
}
#endif

#ifdef arch_atomic64_inc_and_test
#define atomic64_inc_and_test atomic64_inc_and_test
static __always_inline bool atomic64_inc_and_test(atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_inc_and_test(v);
}
#endif

static __always_inline int atomic_add_return(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_add_return(i, v);
}

static __always_inline s64 atomic64_add_return(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_add_return(i, v);
}

static __always_inline int atomic_sub_return(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_sub_return(i, v);
}

static __always_inline s64 atomic64_sub_return(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_sub_return(i, v);
}

static __always_inline int atomic_fetch_add(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_add(i, v);
}

static __always_inline s64 atomic64_fetch_add(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_add(i, v);
}

static __always_inline int atomic_fetch_sub(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_sub(i, v);
}

static __always_inline s64 atomic64_fetch_sub(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_sub(i, v);
}

static __always_inline int atomic_fetch_and(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_and(i, v);
}

static __always_inline s64 atomic64_fetch_and(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_and(i, v);
}

static __always_inline int atomic_fetch_or(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_or(i, v);
}

static __always_inline s64 atomic64_fetch_or(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_or(i, v);
}

static __always_inline int atomic_fetch_xor(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_xor(i, v);
}

static __always_inline s64 atomic64_fetch_xor(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_xor(i, v);
}

#ifdef arch_atomic_sub_and_test
#define atomic_sub_and_test atomic_sub_and_test
static __always_inline bool atomic_sub_and_test(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_sub_and_test(i, v);
}
#endif

#ifdef arch_atomic64_sub_and_test
#define atomic64_sub_and_test atomic64_sub_and_test
static __always_inline bool atomic64_sub_and_test(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_sub_and_test(i, v);
}
#endif

#ifdef arch_atomic_add_negative
#define atomic_add_negative atomic_add_negative
static __always_inline bool atomic_add_negative(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_add_negative(i, v);
}
#endif

#ifdef arch_atomic64_add_negative
#define atomic64_add_negative atomic64_add_negative
static __always_inline bool atomic64_add_negative(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_add_negative(i, v);
}
#endif

/*
 * Ordering variants. The arch provides arch_*_{relaxed,acquire,release};
 * without wrappers for them <linux/atomic.h> would fall back to the fully
 * ordered operations.
 */
#ifdef arch_atomic_add_return_relaxed
#define atomic_add_return_relaxed atomic_add_return_relaxed
static __always_inline int atomic_add_return_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_add_return_relaxed(i, v);
}
#endif

#ifdef arch_atomic_add_return_acquire
#define atomic_add_return_acquire atomic_add_return_acquire
static __always_inline int atomic_add_return_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_add_return_acquire(i, v);
}
#endif

#ifdef arch_atomic_add_return_release
#define atomic_add_return_release atomic_add_return_release
static __always_inline int atomic_add_return_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_add_return_release(i, v);
}
#endif

#ifdef arch_atomic_sub_return_relaxed
#define atomic_sub_return_relaxed atomic_sub_return_relaxed
static __always_inline int atomic_sub_return_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_sub_return_relaxed(i, v);
}
#endif

#ifdef arch_atomic_sub_return_acquire
#define atomic_sub_return_acquire atomic_sub_return_acquire
static __always_inline int atomic_sub_return_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_sub_return_acquire(i, v);
}
#endif

#ifdef arch_atomic_sub_return_release
#define atomic_sub_return_release atomic_sub_return_release
static __always_inline int atomic_sub_return_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_sub_return_release(i, v);
}
#endif

#ifdef arch_atomic_fetch_add_relaxed
#define atomic_fetch_add_relaxed atomic_fetch_add_relaxed
static __always_inline int atomic_fetch_add_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_add_relaxed(i, v);
}
#endif

#ifdef arch_atomic_fetch_add_acquire
#define atomic_fetch_add_acquire atomic_fetch_add_acquire
static __always_inline int atomic_fetch_add_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_add_acquire(i, v);
}
#endif

#ifdef arch_atomic_fetch_add_release
#define atomic_fetch_add_release atomic_fetch_add_release
static __always_inline int atomic_fetch_add_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_add_release(i, v);
}
#endif

#ifdef arch_atomic_fetch_sub_relaxed
#define atomic_fetch_sub_relaxed atomic_fetch_sub_relaxed
static __always_inline int atomic_fetch_sub_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_sub_relaxed(i, v);
}
#endif

#ifdef arch_atomic_fetch_sub_acquire
#define atomic_fetch_sub_acquire atomic_fetch_sub_acquire
static __always_inline int atomic_fetch_sub_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_sub_acquire(i, v);
}
#endif

#ifdef arch_atomic_fetch_sub_release
#define atomic_fetch_sub_release atomic_fetch_sub_release
static __always_inline int atomic_fetch_sub_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_sub_release(i, v);
}
#endif

#ifdef arch_atomic_fetch_and_relaxed
#define atomic_fetch_and_relaxed atomic_fetch_and_relaxed
static __always_inline int atomic_fetch_and_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_and_relaxed(i, v);
}
#endif

#ifdef arch_atomic_fetch_and_acquire
#define atomic_fetch_and_acquire atomic_fetch_and_acquire
static __always_inline int atomic_fetch_and_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_and_acquire(i, v);
}
#endif

#ifdef arch_atomic_fetch_and_release
#define atomic_fetch_and_release atomic_fetch_and_release
static __always_inline int atomic_fetch_and_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_and_release(i, v);
}
#endif

#ifdef arch_atomic_fetch_or_relaxed
#define atomic_fetch_or_relaxed atomic_fetch_or_relaxed
static __always_inline int atomic_fetch_or_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_or_relaxed(i, v);
}
#endif

#ifdef arch_atomic_fetch_or_acquire
#define atomic_fetch_or_acquire atomic_fetch_or_acquire
static __always_inline int atomic_fetch_or_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_or_acquire(i, v);
}
#endif

#ifdef arch_atomic_fetch_or_release
#define atomic_fetch_or_release atomic_fetch_or_release
static __always_inline int atomic_fetch_or_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_or_release(i, v);
}
#endif

#ifdef arch_atomic_fetch_xor_relaxed
#define atomic_fetch_xor_relaxed atomic_fetch_xor_relaxed
static __always_inline int atomic_fetch_xor_relaxed(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_xor_relaxed(i, v);
}
#endif

#ifdef arch_atomic_fetch_xor_acquire
#define atomic_fetch_xor_acquire atomic_fetch_xor_acquire
static __always_inline int atomic_fetch_xor_acquire(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_xor_acquire(i, v);
}
#endif

#ifdef arch_atomic_fetch_xor_release
#define atomic_fetch_xor_release atomic_fetch_xor_release
static __always_inline int atomic_fetch_xor_release(int i, atomic_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_fetch_xor_release(i, v);
}
#endif

#ifdef arch_atomic_xchg_relaxed
#define atomic_xchg_relaxed atomic_xchg_relaxed
static __always_inline int atomic_xchg_relaxed(atomic_t *v, int i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_xchg_relaxed(v, i);
}
#endif

#ifdef arch_atomic_xchg_acquire
#define atomic_xchg_acquire atomic_xchg_acquire
static __always_inline int atomic_xchg_acquire(atomic_t *v, int i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_xchg_acquire(v, i);
}
#endif

#ifdef arch_atomic_xchg_release
#define atomic_xchg_release atomic_xchg_release
static __always_inline int atomic_xchg_release(atomic_t *v, int i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_xchg_release(v, i);
}
#endif

#ifdef arch_atomic_cmpxchg_relaxed
#define atomic_cmpxchg_relaxed atomic_cmpxchg_relaxed
static __always_inline int atomic_cmpxchg_relaxed(atomic_t *v, int old, int new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_cmpxchg_relaxed(v, old, new);
}
#endif

#ifdef arch_atomic_cmpxchg_acquire
#define atomic_cmpxchg_acquire atomic_cmpxchg_acquire
static __always_inline int atomic_cmpxchg_acquire(atomic_t *v, int old, int new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_cmpxchg_acquire(v, old, new);
}
#endif

#ifdef arch_atomic_cmpxchg_release
#define atomic_cmpxchg_release atomic_cmpxchg_release
static __always_inline int atomic_cmpxchg_release(atomic_t *v, int old, int new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic_cmpxchg_release(v, old, new);
}
#endif

/* The fully ordered operations above are provided by the arch. */
#define atomic_add_return atomic_add_return
#define atomic_sub_return atomic_sub_return
#define atomic_fetch_add atomic_fetch_add
#define atomic_fetch_sub atomic_fetch_sub
#define atomic_fetch_and atomic_fetch_and
#define atomic_fetch_or atomic_fetch_or
#define atomic_fetch_xor atomic_fetch_xor
#define atomic_xchg atomic_xchg
#define atomic_cmpxchg atomic_cmpxchg

#ifdef arch_atomic64_add_return_relaxed
#define atomic64_add_return_relaxed atomic64_add_return_relaxed
static __always_inline s64 atomic64_add_return_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_add_return_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_add_return_acquire
#define atomic64_add_return_acquire atomic64_add_return_acquire
static __always_inline s64 atomic64_add_return_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_add_return_acquire(i, v);
}
#endif

#ifdef arch_atomic64_add_return_release
#define atomic64_add_return_release atomic64_add_return_release
static __always_inline s64 atomic64_add_return_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_add_return_release(i, v);
}
#endif

#ifdef arch_atomic64_sub_return_relaxed
#define atomic64_sub_return_relaxed atomic64_sub_return_relaxed
static __always_inline s64 atomic64_sub_return_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_sub_return_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_sub_return_acquire
#define atomic64_sub_return_acquire atomic64_sub_return_acquire
static __always_inline s64 atomic64_sub_return_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_sub_return_acquire(i, v);
}
#endif

#ifdef arch_atomic64_sub_return_release
#define atomic64_sub_return_release atomic64_sub_return_release
static __always_inline s64 atomic64_sub_return_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_sub_return_release(i, v);
}
#endif

#ifdef arch_atomic64_fetch_add_relaxed
#define atomic64_fetch_add_relaxed atomic64_fetch_add_relaxed
static __always_inline s64 atomic64_fetch_add_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_add_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_fetch_add_acquire
#define atomic64_fetch_add_acquire atomic64_fetch_add_acquire
static __always_inline s64 atomic64_fetch_add_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_add_acquire(i, v);
}
#endif

#ifdef arch_atomic64_fetch_add_release
#define atomic64_fetch_add_release atomic64_fetch_add_release
static __always_inline s64 atomic64_fetch_add_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_add_release(i, v);
}
#endif

#ifdef arch_atomic64_fetch_sub_relaxed
#define atomic64_fetch_sub_relaxed atomic64_fetch_sub_relaxed
static __always_inline s64 atomic64_fetch_sub_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_sub_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_fetch_sub_acquire
#define atomic64_fetch_sub_acquire atomic64_fetch_sub_acquire
static __always_inline s64 atomic64_fetch_sub_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_sub_acquire(i, v);
}
#endif

#ifdef arch_atomic64_fetch_sub_release
#define atomic64_fetch_sub_release atomic64_fetch_sub_release
static __always_inline s64 atomic64_fetch_sub_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_sub_release(i, v);
}
#endif

#ifdef arch_atomic64_fetch_and_relaxed
#define atomic64_fetch_and_relaxed atomic64_fetch_and_relaxed
static __always_inline s64 atomic64_fetch_and_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_and_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_fetch_and_acquire
#define atomic64_fetch_and_acquire atomic64_fetch_and_acquire
static __always_inline s64 atomic64_fetch_and_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_and_acquire(i, v);
}
#endif

#ifdef arch_atomic64_fetch_and_release
#define atomic64_fetch_and_release atomic64_fetch_and_release
static __always_inline s64 atomic64_fetch_and_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_and_release(i, v);
}
#endif

#ifdef arch_atomic64_fetch_or_relaxed
#define atomic64_fetch_or_relaxed atomic64_fetch_or_relaxed
static __always_inline s64 atomic64_fetch_or_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_or_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_fetch_or_acquire
#define atomic64_fetch_or_acquire atomic64_fetch_or_acquire
static __always_inline s64 atomic64_fetch_or_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_or_acquire(i, v);
}
#endif

#ifdef arch_atomic64_fetch_or_release
#define atomic64_fetch_or_release atomic64_fetch_or_release
static __always_inline s64 atomic64_fetch_or_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_or_release(i, v);
}
#endif

#ifdef arch_atomic64_fetch_xor_relaxed
#define atomic64_fetch_xor_relaxed atomic64_fetch_xor_relaxed
static __always_inline s64 atomic64_fetch_xor_relaxed(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_xor_relaxed(i, v);
}
#endif

#ifdef arch_atomic64_fetch_xor_acquire
#define atomic64_fetch_xor_acquire atomic64_fetch_xor_acquire
static __always_inline s64 atomic64_fetch_xor_acquire(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_xor_acquire(i, v);
}
#endif

#ifdef arch_atomic64_fetch_xor_release
#define atomic64_fetch_xor_release atomic64_fetch_xor_release
static __always_inline s64 atomic64_fetch_xor_release(s64 i, atomic64_t *v)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_fetch_xor_release(i, v);
}
#endif

#ifdef arch_atomic64_xchg_relaxed
#define atomic64_xchg_relaxed atomic64_xchg_relaxed
static __always_inline s64 atomic64_xchg_relaxed(atomic64_t *v, s64 i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_xchg_relaxed(v, i);
}
#endif

#ifdef arch_atomic64_xchg_acquire
#define atomic64_xchg_acquire atomic64_xchg_acquire
static __always_inline s64 atomic64_xchg_acquire(atomic64_t *v, s64 i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_xchg_acquire(v, i);
}
#endif

#ifdef arch_atomic64_xchg_release
#define atomic64_xchg_release atomic64_xchg_release
static __always_inline s64 atomic64_xchg_release(atomic64_t *v, s64 i)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_xchg_release(v, i);
}
#endif

#ifdef arch_atomic64_cmpxchg_relaxed
#define atomic64_cmpxchg_relaxed atomic64_cmpxchg_relaxed
static __always_inline s64 atomic64_cmpxchg_relaxed(atomic64_t *v, s64 old, s64 new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_cmpxchg_relaxed(v, old, new);
}
#endif

#ifdef arch_atomic64_cmpxchg_acquire
#define atomic64_cmpxchg_acquire atomic64_cmpxchg_acquire
static __always_inline s64 atomic64_cmpxchg_acquire(atomic64_t *v, s64 old, s64 new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_cmpxchg_acquire(v, old, new);
}
#endif

#ifdef arch_atomic64_cmpxchg_release
#define atomic64_cmpxchg_release atomic64_cmpxchg_release
static __always_inline s64 atomic64_cmpxchg_release(atomic64_t *v, s64 old, s64 new)
{
	kasan_check_write(v, sizeof(*v));
	return arch_atomic64_cmpxchg_release(v, old, new);
}
#endif

/* The fully ordered operations above are provided by the arch. */
#define atomic64_add_return atomic64_add_return
#define atomic64_sub_return atomic64_sub_return
#define atomic64_fetch_add atomic64_fetch_add
#define atomic64_fetch_sub atomic64_fetch_sub
#define atomic64_fetch_and atomic64_fetch_and
#define atomic64_fetch_or atomic64_fetch_or
#define atomic64_fetch_xor atomic64_fetch_xor
#define atomic64_xchg atomic64_xchg
#define atomic64_cmpxchg atomic64_cmpxchg

#ifdef arch_xchg_relaxed
#define xchg_relaxed(ptr, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_xchg_relaxed(__ai_ptr, (new));	\
})
#endif

#ifdef arch_xchg_acquire
#define xchg_acquire(ptr, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_xchg_acquire(__ai_ptr, (new));	\
})
#endif

#ifdef arch_xchg_release
#define xchg_release(ptr, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_xchg_release(__ai_ptr, (new));	\
})
#endif

#ifdef arch_cmpxchg_relaxed
#define cmpxchg_relaxed(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg_relaxed(__ai_ptr, (old), (new));	\
})
#endif

#ifdef arch_cmpxchg_acquire
#define cmpxchg_acquire(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg_acquire(__ai_ptr, (old), (new));	\
})
#endif

#ifdef arch_cmpxchg_release
#define cmpxchg_release(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg_release(__ai_ptr, (old), (new));	\
})
#endif

#ifdef arch_cmpxchg64_relaxed
#define cmpxchg64_relaxed(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg64_relaxed(__ai_ptr, (old), (new));	\
})
#endif

#ifdef arch_cmpxchg64_acquire
#define cmpxchg64_acquire(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg64_acquire(__ai_ptr, (old), (new));	\
})
#endif

#ifdef arch_cmpxchg64_release
#define cmpxchg64_release(ptr, old, new)	\
({	\
	typeof(ptr) __ai_ptr = (ptr);	\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));	\
	arch_cmpxchg64_release(__ai_ptr, (old), (new));	\
})
#endif

#define xchg(ptr, new)							\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_xchg(__ai_ptr, (new));					\
})

#define cmpxchg(ptr, old, new)						\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_cmpxchg(__ai_ptr, (old), (new));				\
})

#define sync_cmpxchg(ptr, old, new)					\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_sync_cmpxchg(__ai_ptr, (old), (new));			\
})

#define cmpxchg_local(ptr, old, new)					\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_cmpxchg_local(__ai_ptr, (old), (new));			\
})

#define cmpxchg64(ptr, old, new)					\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_cmpxchg64(__ai_ptr, (old), (new));				\
})

#define cmpxchg64_local(ptr, old, new)					\
({									\
	typeof(ptr) __ai_ptr = (ptr);					\
	kasan_check_write(__ai_ptr, sizeof(*__ai_ptr));			\
	arch_cmpxchg64_local(__ai_ptr, (old), (new));			\
})

#define cmpxchg_double(p1, p2, o1, o2, n1, n2)				\
({									\
	typeof(p1) __ai_p1 = (p1);					\
	kasan_check_write(__ai_p1, 2 * sizeof(*__ai_p1));		\
	arch_cmpxchg_double(__ai_p1, (p2), (o1), (o2), (n1), (n2));	\
})

#define cmpxchg_double_local(p1, p2, o1, o2, n1, n2)				\
({										\
	typeof(p1) __ai_p1 = (p1);						\
	kasan_check_write(__ai_p1, 2 * sizeof(*__ai_p1));			\
	arch_cmpxchg_double_local(__ai_p1, (p2), (o1), (o2), (n1), (n2));	\
})

#endif /* _LINUX_ATOMIC_INSTRUMENTED_H */

/*
 *
 */
#define __is_threaded (0)
#define _THREAD_PRIVATE_MUTEX(x)
#define _THREAD_PRIVATE_MUTEX_LOCK(x)
#define _THREAD_PRIVATE_MUTEX_UNLOCK(x)
#define _THREAD_PRIVATE(a, b, c)  (c)
#define _THREAD_PRIVATE_DT(a, b, c, d) ((void)(__THREAD_NAME(a)), (void)(c), (d))

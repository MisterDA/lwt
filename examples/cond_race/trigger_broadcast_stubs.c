/* trigger_broadcast_stubs.c
 *
 * C stubs for the OCaml broadcast UAF trigger.
 * Uses Lwt's public C API (lwt_unix.h) to exercise lwt_unix_condition_broadcast.
 *
 * The bug: In lwt_unix_condition_broadcast on Windows, the iteration does:
 *
 *   for (node = condition->waiters; node; node = node->next)
 *     SetEvent(node->event);
 *
 * After SetEvent(node->event), the waiting thread wakes up. Since the wait_list
 * node is stack-allocated in lwt_unix_condition_wait, the waiter returns from
 * that function and its stack frame is invalidated. Then broadcast reads
 * node->next from freed/reused stack memory. This is a use-after-free.
 *
 * This file creates a scenario with multiple waiter threads and a broadcaster
 * thread to maximize the chance of the race occurring.
 */

#include "lwt_unix.h"

#include <caml/mlvalues.h>
#include <caml/memory.h>

#ifdef LWT_ON_WINDOWS
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

/* Shared state */
static lwt_unix_condition g_cond;
static lwt_unix_mutex g_mutex;
static volatile int g_go = 0;       /* Predicate for waiters */
static volatile int g_running = 0;  /* Whether the test is active */
static volatile int g_iterations = 0;

#define NUM_WAITERS 8

/*
 * Waiter thread function.
 * Repeatedly waits on the condition variable. Each wait() call creates a
 * stack-allocated node. After being woken by broadcast, the node is dead
 * but broadcast may still be iterating through it.
 *
 * To increase the chance of triggering the UAF, we do extra stack work
 * after waking to clobber the memory where the node used to live.
 */
static void *waiter_func(void *arg) {
    volatile char stack_clobber[512];
    (void)arg;

    while (g_running) {
        lwt_unix_mutex_lock(&g_mutex);

        /* Wait until broadcaster sets g_go */
        while (!g_go && g_running) {
            lwt_unix_condition_wait(&g_cond, &g_mutex);
            /* At this point, our stack-allocated wait_list node from inside
             * lwt_unix_condition_wait is GONE. If broadcast was still iterating
             * through it (reading node->next), it's reading garbage. */

            /* Immediately clobber the stack to make the UAF more visible */
            memset((void *)stack_clobber, 0xCC, sizeof(stack_clobber));
        }

        lwt_unix_mutex_unlock(&g_mutex);

        /* Do some stack-heavy work to reuse the stack space */
        memset((void *)stack_clobber, 0xDD, sizeof(stack_clobber));
    }
    return NULL;
}

/*
 * Broadcaster thread function.
 * Repeatedly sets the predicate and calls broadcast to wake ALL waiters.
 * The race: broadcast iterates the linked list of stack-allocated nodes,
 * calling SetEvent on each. After each SetEvent, the waiter may wake and
 * destroy its node before broadcast reads node->next.
 */
static void *broadcaster_func(void *arg) {
    (void)arg;

    while (g_running) {
        /* Set the predicate so waiters proceed after waking */
        lwt_unix_mutex_lock(&g_mutex);
        g_go = 1;
        lwt_unix_mutex_unlock(&g_mutex);

        /* BROADCAST: triggers the bug.
         * This iterates all waiter nodes. After SetEvent on each node,
         * the waiter thread may return from condition_wait, destroying
         * the stack-allocated node. Then broadcast reads node->next = UAF. */
        lwt_unix_condition_broadcast(&g_cond);

        g_iterations++;

        /* Reset predicate so waiters go back to waiting */
        lwt_unix_mutex_lock(&g_mutex);
        g_go = 0;
        lwt_unix_mutex_unlock(&g_mutex);

        /* Small delay to let waiters re-enter wait state.
         * A smaller delay increases race probability. */
#ifdef LWT_ON_WINDOWS
        /* No sleep — tight loop maximizes race window */
        SwitchToThread();
#else
        sched_yield();
#endif
    }
    return NULL;
}

/* --- OCaml stubs --- */

CAMLprim value caml_start_broadcast_torture(value unit) {
    CAMLparam1(unit);
    int i;

    lwt_unix_mutex_init(&g_mutex);
    lwt_unix_condition_init(&g_cond);
    g_running = 1;
    g_go = 0;
    g_iterations = 0;

    /* Start waiter threads */
    for (i = 0; i < NUM_WAITERS; i++) {
        lwt_unix_launch_thread(waiter_func, NULL);
    }

    /* Start broadcaster thread */
    lwt_unix_launch_thread(broadcaster_func, NULL);

    CAMLreturn(Val_unit);
}

CAMLprim value caml_stop_broadcast_torture(value unit) {
    CAMLparam1(unit);
    int iters;

    g_running = 0;

    /* Wake all waiters so they can see g_running=0 and exit */
    lwt_unix_mutex_lock(&g_mutex);
    g_go = 1;
    lwt_unix_mutex_unlock(&g_mutex);
    lwt_unix_condition_broadcast(&g_cond);

    /* Give threads time to exit */
#ifdef LWT_ON_WINDOWS
    Sleep(500);
#else
    usleep(500000);
#endif

    iters = g_iterations;

    lwt_unix_condition_destroy(&g_cond);
    lwt_unix_mutex_destroy(&g_mutex);

    CAMLreturn(Val_int(iters));
}

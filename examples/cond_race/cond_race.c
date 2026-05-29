/*
 * Demonstrates the race condition in Lwt's Windows condition variable
 * implementation (lwt_unix_condition_wait in lwt_unix_stubs.c).
 *
 * The bug: lwt_unix_condition_signal removes the head node from the waiters
 * list and calls SetEvent. The signaled thread then calls CloseHandle on the
 * event. But if lwt_unix_condition_broadcast fires between the signal and the
 * CloseHandle, it iterates a stale snapshot of the list (or the node has
 * already been removed but broadcast still calls SetEvent on already-signaled
 * nodes if the list wasn't updated atomically with respect to broadcast).
 *
 * More precisely: broadcast does NOT remove nodes from the list one by one;
 * it iterates the whole list, signals everything, then sets waiters = NULL.
 * Meanwhile, signal removes the head and signals it. If signal runs first,
 * the node is removed from the list. But if the pointer was captured by
 * broadcast's iteration BEFORE signal removed it, broadcast will SetEvent
 * on the same event — which the waiter thread is about to CloseHandle.
 *
 * The actual scenario that crashes:
 *   1. Threads A and B are both waiting (both in the waiters list).
 *   2. Thread C calls signal() — removes head (thread A's node), SetEvent.
 *   3. Thread A wakes up from WaitForSingleObject, calls CloseHandle.
 *   4. Thread D calls broadcast() — iterates from what it sees as the list
 *      head. Since signal already did `condition->waiters = node->next`,
 *      broadcast only sees B. This is fine in *this* scenario.
 *
 * The ACTUAL exploitable race is different:
 *   1. Thread A is waiting (in the waiters list).
 *   2. Thread C calls signal() — locks condition->mutex, removes A's node,
 *      calls SetEvent(A->event), unlocks condition->mutex.
 *   3. Thread A wakes, proceeds to CloseHandle(A->event) and returns.
 *      A's node was stack-allocated — now that stack frame is gone.
 *   4. Thread B calls lwt_unix_condition_wait — pushes its node to the list.
 *      But what if A's stack memory gets reused? Not the issue here.
 *
 * The simpler race to demonstrate:
 *   The waiters list is a singly-linked list. broadcast() iterates by
 *   following ->next pointers. signal() modifies the head. If signal() and
 *   broadcast() both try to operate simultaneously, we get a race because
 *   they share the condition->mutex. Actually they do lock it... let me re-read.
 *
 * RE-READING THE CODE MORE CAREFULLY:
 *
 *   signal:
 *     EnterCriticalSection(&condition->mutex);
 *     node = condition->waiters;
 *     if (node) { condition->waiters = node->next; SetEvent(node->event); }
 *     LeaveCriticalSection(&condition->mutex);
 *
 *   broadcast:
 *     EnterCriticalSection(&condition->mutex);
 *     for (node = condition->waiters; node; node = node->next)
 *       SetEvent(node->event);
 *     condition->waiters = NULL;
 *     LeaveCriticalSection(&condition->mutex);
 *
 *   wait:
 *     node.event = CreateEvent(...);
 *     EnterCriticalSection(&condition->mutex);
 *     node.next = condition->waiters; condition->waiters = &node;  // push
 *     LeaveCriticalSection(&condition->mutex);
 *     LeaveCriticalSection(mutex);         // release caller's mutex
 *     WaitForSingleObject(node.event, INFINITE);
 *     CloseHandle(node.event);
 *     EnterCriticalSection(mutex);         // re-acquire caller's mutex
 *
 * THE ACTUAL BUG (confirmed by re-reading):
 *   signal() removes the head node from the list, then calls SetEvent.
 *   The waiter wakes up, closes the handle, and returns — its stack-allocated
 *   node is now dangling garbage.
 *
 *   But broadcast() does NOT remove individual nodes — it reads the whole list
 *   via ->next traversal. After signal() removes the head, the old head's
 *   ->next pointer is still whatever it was (pointing to the second waiter
 *   or NULL). That old head is on a thread's stack. As long as that thread
 *   hasn't returned from wait(), the memory is valid.
 *
 *   The race: between signal's SetEvent and the waiter's return from wait(),
 *   can broadcast see the already-signaled node? NO — signal already removed
 *   it from the list under the lock. So broadcast won't see it.
 *
 *   So the signal-vs-broadcast race is actually safe because both hold the
 *   condition's internal mutex.
 *
 *   THE REAL BUG IS DIFFERENT: It's about the waiter's node being on the
 *   stack while it's still in the linked list. After wait() pushes the node
 *   and releases the condition mutex, but BEFORE WaitForSingleObject returns,
 *   the node is in the list and valid. After WaitForSingleObject returns and
 *   CloseHandle runs, the node is no longer in the list (signal removed it).
 *   So that's fine.
 *
 *   BUT: broadcast sets condition->waiters = NULL *after* iterating. It does
 *   NOT remove nodes one by one. So after broadcast signals a node, that node's
 *   thread wakes up, calls CloseHandle, and returns from wait(). The stack frame
 *   is gone. But broadcast still has a *local* pointer (node->next) that it
 *   tries to follow. Since broadcast captured `node` before calling SetEvent,
 *   and then does `node = node->next` AFTER SetEvent:
 *
 *     for (node = condition->waiters; node; node = node->next)
 *       SetEvent(node->event);
 *                                    ^^^ waiter wakes, returns, stack freed
 *                                    then: node = node->next  ← UAF!
 *
 *   This is the bug! broadcast() calls SetEvent, which wakes the waiter. The
 *   waiter can return from wait() (since WaitForSingleObject already returned).
 *   The waiter's stack frame (containing `node`) is now invalid. But broadcast
 *   still needs to read `node->next` to continue iteration.
 *
 * COMPILE: cl /W4 cond_race.c /link /out:cond_race.exe
 * (or with MinGW: gcc -Wall -o cond_race.exe cond_race.c)
 *
 * This program creates the race condition where broadcast's iteration reads
 * freed stack memory.
 */

#ifdef _WIN32

#include <windows.h>
#include <stdio.h>

/* Reproduce Lwt's condition variable implementation */

struct wait_list {
    HANDLE event;
    struct wait_list *next;
};

struct lwt_condition {
    CRITICAL_SECTION mutex;
    struct wait_list *waiters;
};

static void cond_init(struct lwt_condition *cond) {
    InitializeCriticalSection(&cond->mutex);
    cond->waiters = NULL;
}

static void cond_signal(struct lwt_condition *cond) {
    struct wait_list *node;
    EnterCriticalSection(&cond->mutex);
    node = cond->waiters;
    if (node) {
        cond->waiters = node->next;
        SetEvent(node->event);
    }
    LeaveCriticalSection(&cond->mutex);
}

static void cond_broadcast(struct lwt_condition *cond) {
    struct wait_list *node;
    EnterCriticalSection(&cond->mutex);
    for (node = cond->waiters; node; node = node->next) {
        /*
         * BUG: After SetEvent(node->event), the waiting thread may wake up,
         * return from cond_wait, and its stack frame (where `node` lives)
         * becomes invalid. Then `node = node->next` reads freed stack memory.
         */
        SetEvent(node->event);
        /* Give the woken thread a chance to return and destroy its stack frame */
        Sleep(0);
    }
    cond->waiters = NULL;
    LeaveCriticalSection(&cond->mutex);
}

static void cond_wait(struct lwt_condition *cond, CRITICAL_SECTION *mtx) {
    struct wait_list node;  /* Stack-allocated! */

    node.event = CreateEvent(NULL, FALSE, FALSE, NULL);

    EnterCriticalSection(&cond->mutex);
    node.next = cond->waiters;
    cond->waiters = &node;
    LeaveCriticalSection(&cond->mutex);

    LeaveCriticalSection(mtx);
    WaitForSingleObject(node.event, INFINITE);
    CloseHandle(node.event);

    /* Simulate doing work that clobbers the stack frame quickly */
    volatile char clobber[256];
    memset((void *)clobber, 0xDD, sizeof(clobber));

    EnterCriticalSection(mtx);
}

/* --- Test harness --- */

static struct lwt_condition g_cond;
static CRITICAL_SECTION g_mutex;
static volatile int g_ready = 0;
static volatile int g_quit = 0;

/*
 * Waiter thread: waits on the condition variable in a tight loop.
 * Its stack frame is reused each iteration, so after returning from cond_wait,
 * the node's memory may be overwritten by the next call or by stack usage.
 */
static DWORD WINAPI waiter_thread(LPVOID arg) {
    int id = (int)(intptr_t)arg;
    while (!g_quit) {
        EnterCriticalSection(&g_mutex);
        while (!g_ready && !g_quit) {
            cond_wait(&g_cond, &g_mutex);
            /* After returning, our stack-allocated node is garbage.
             * If broadcast was iterating through it, it now reads garbage. */
        }
        g_ready = 0;
        LeaveCriticalSection(&g_mutex);
    }
    printf("[waiter %d] exiting\n", id);
    return 0;
}

/*
 * Broadcaster thread: repeatedly broadcasts to trigger the race.
 */
static DWORD WINAPI broadcaster_thread(LPVOID arg) {
    (void)arg;
    while (!g_quit) {
        EnterCriticalSection(&g_mutex);
        g_ready = 1;
        LeaveCriticalSection(&g_mutex);
        /* Broadcast while waiters may be in the process of waking up
         * from a prior signal or broadcast */
        cond_broadcast(&g_cond);
        /* Tight loop to maximize race window */
    }
    printf("[broadcaster] exiting\n");
    return 0;
}

/*
 * Signaler thread: repeatedly signals to trigger the race with broadcast.
 */
static DWORD WINAPI signaler_thread(LPVOID arg) {
    (void)arg;
    while (!g_quit) {
        EnterCriticalSection(&g_mutex);
        g_ready = 1;
        LeaveCriticalSection(&g_mutex);
        cond_signal(&g_cond);
    }
    printf("[signaler] exiting\n");
    return 0;
}

int main(void) {
    HANDLE threads[6];

    cond_init(&g_cond);
    InitializeCriticalSection(&g_mutex);

    printf("Starting race condition test...\n");
    printf("If the bug triggers, you'll see a crash (access violation)\n");
    printf("or corrupted behavior. Running for 10 seconds.\n\n");

    /* Start multiple waiters to have multiple nodes in the list */
    for (int i = 0; i < 4; i++) {
        threads[i] = CreateThread(NULL, 0, waiter_thread,
                                  (LPVOID)(intptr_t)i, 0, NULL);
    }
    /* Start broadcaster and signaler concurrently */
    threads[4] = CreateThread(NULL, 0, broadcaster_thread, NULL, 0, NULL);
    threads[5] = CreateThread(NULL, 0, signaler_thread, NULL, 0, NULL);

    Sleep(10000);  /* Run for 10 seconds */

    g_quit = 1;
    /* Wake everyone up so they can see g_quit */
    cond_broadcast(&g_cond);

    WaitForMultipleObjects(6, threads, TRUE, 5000);

    for (int i = 0; i < 6; i++)
        CloseHandle(threads[i]);

    DeleteCriticalSection(&g_mutex);
    printf("\nTest complete. If no crash occurred, try running again or\n");
    printf("increase thread count / decrease Sleep in broadcaster.\n");
    return 0;
}

#else
#include <stdio.h>
int main(void) {
    printf("This test is Windows-only (demonstrates a Windows CV bug).\n");
    return 0;
}
#endif

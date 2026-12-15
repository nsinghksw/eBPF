/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Nishant Singh <nsinghksw@gmail.com>
 *
 * Companion file for the paper
 *   "Investigating Memory Leaks at Runtime on Linux-Based IoT and Edge Systems
 *    with eBPF: A Tutorial and Evidence Comparison with LeakSanitizer (LSan)"
 *   N. Singh, R. Kumar, and S. Singh. DOI: 10.5281/zenodo.24718870
 *   https://doi.org/10.5281/zenodo.24718870
 * Repository: https://github.com/nsinghksw/eBPF
 *
 * Licensed under the MIT License; see the LICENSE file in the repository root.
 */
/*
 * leak_fixture.c - controlled allocation fixture for the paper
 * "Investigating Memory Leaks at Runtime ... with eBPF: A Tutorial and
 *  Comparison with LeakSanitizer (LSan)".
 *
 * The same source is built twice:
 *   plain : cc -O0 -g -fno-omit-frame-pointer -pthread leak_fixture.c -o leak_fixture
 *   LSan  : cc -O0 -g -fno-omit-frame-pointer -pthread -fsanitize=leak \
 *              leak_fixture.c -o leak_fixture_lsan
 *
 * Usage: leak_fixture MODE [--handshake]
 *   MODE is one of:
 *     freed      malloc(256) then free                    -> no leak expected
 *     direct     malloc(64), pointer discarded            -> direct leak 64 B
 *     indirect   parent malloc(32) holds child malloc(48),
 *                parent pointer discarded                 -> direct 32 B + indirect 48 B
 *     reachable  malloc(128) stored in a global           -> LSan: no leak;
 *                                                            tracer: outstanding 128 B
 *     worker     worker thread mallocs 96 B, main thread frees it
 *                                                         -> no leak (cross-thread release)
 *     abrupt     direct leak of 64 B, then _exit(0)       -> LSan exit check bypassed
 *     explicit   direct leak of 64 B, explicit recoverable leak check,
 *                then normal exit                         -> LSan reports during the run
 *     bench N    N malloc(64)/free pairs (overhead workload); prints
 *                "BENCH_NS <ns> ITERS <N>" on stderr, timing only the loop
 *
 * --handshake: print "READY <pid>" and wait for one line on stdin before the
 * controlled allocations, then print "DONE" and wait for one more line before
 * exiting.  This lets a tracer attach before the allocations and snapshot its
 * maps while the process is still alive, instead of guessing a start delay.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Weak reference: resolved only when the LSan runtime is linked. */
extern int __lsan_do_recoverable_leak_check(void) __attribute__((weak));

/* Global root used by the "reachable" mode. */
void *volatile g_cache = NULL;

/* Sink so the compiler cannot drop allocations. */
void *volatile g_sink = NULL;

struct parent { void *child; char pad[24]; };   /* 32 bytes on x86-64 */

static int handshake = 0;

static void wait_line(const char *msg)
{
    char buf[64];
    if (!handshake) return;
    printf("%s\n", msg);
    fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) { /* EOF: continue */ }
}

/* Each allocation goes through a distinct, non-inlined function so that the
 * captured user stacks are distinguishable in tracer output. */
__attribute__((noinline)) static void do_freed(void)
{
    void *p = malloc(256);
    g_sink = p;
    free(p);
    g_sink = NULL;
}

__attribute__((noinline)) static void do_direct(void)
{
    void *p = malloc(64);
    memset(p, 0xab, 64);
    g_sink = p;
    g_sink = NULL;          /* last reference discarded */
}

__attribute__((noinline)) static void do_indirect(void)
{
    struct parent *pa = malloc(sizeof *pa);
    pa->child = malloc(48);
    memset(pa->child, 0xcd, 48);
    g_sink = pa;
    g_sink = NULL;          /* parent lost; child reachable only via parent */
}

__attribute__((noinline)) static void do_reachable(void)
{
    g_cache = malloc(128);  /* retained through a global root */
    memset(g_cache, 0xef, 128);
}

static void *worker_main(void *arg)
{
    void **out = arg;
    *out = malloc(96);
    return NULL;
}

__attribute__((noinline)) static void do_worker(void)
{
    pthread_t t;
    void *p = NULL;
    pthread_create(&t, NULL, worker_main, &p);
    pthread_join(t, NULL);
    free(p);                /* released by a different thread */
}

__attribute__((noinline)) static void do_bench(long n)
{
    for (long i = 0; i < n; i++) {
        void *p = malloc(64);
        g_sink = p;
        free(p);
    }
    g_sink = NULL;
}

/* Overwrite stack slots that may still hold a stale copy of a discarded
 * pointer, so a conservative scan does not treat it as live. */
__attribute__((noinline)) static void clobber_stack(void)
{
    volatile char buf[4096];
    memset((char *)buf, 0, sizeof buf);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s MODE [N] [--handshake]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    long n = 0;
    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--handshake")) handshake = 1;
        else n = atol(argv[i]);
    }

    char ready[32];
    snprintf(ready, sizeof ready, "READY %d", (int)getpid());
    wait_line(ready);

    if (!strcmp(mode, "freed"))          do_freed();
    else if (!strcmp(mode, "direct"))    do_direct();
    else if (!strcmp(mode, "indirect"))  do_indirect();
    else if (!strcmp(mode, "reachable")) do_reachable();
    else if (!strcmp(mode, "worker"))    do_worker();
    else if (!strcmp(mode, "bench")) {
        struct timespec a, b;
        long iters = n > 0 ? n : 1000000;
        clock_gettime(CLOCK_MONOTONIC, &a);
        do_bench(iters);
        clock_gettime(CLOCK_MONOTONIC, &b);
        fprintf(stderr, "BENCH_NS %lld ITERS %ld\n",
                (long long)(b.tv_sec - a.tv_sec) * 1000000000LL
                    + (b.tv_nsec - a.tv_nsec), iters);
    }
    else if (!strcmp(mode, "abrupt")) {
        do_direct();
        clobber_stack();
        wait_line("DONE");
        _exit(0);           /* bypasses LSan's at-exit check */
    } else if (!strcmp(mode, "explicit")) {
        do_direct();
        clobber_stack();
        if (__lsan_do_recoverable_leak_check) {
            int leaked = __lsan_do_recoverable_leak_check();
            fprintf(stderr, "explicit check returned %d\n", leaked);
        } else {
            fprintf(stderr, "explicit check unavailable in this build\n");
        }
    } else {
        fprintf(stderr, "unknown mode %s\n", mode);
        return 2;
    }

    clobber_stack();
    wait_line("DONE");
    return 0;
}

/*
 * bench_syscall - time one raw syscall in a tight loop.
 *
 *   usage: bench_syscall <nr> <iterations> [arg0]
 *   prints: ns_per_call=<float>
 *
 * Used by scripts/bench_overhead.py to measure what a seccomp filter adds to
 * every syscall.  The probe goes through syscall(2) directly so glibc caching
 * or vDSO shortcuts can never hide the kernel entry we want to measure.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static double now_ns(void) {
    struct timespec ts;
    /* WHY CLOCK_MONOTONIC: served by the vDSO, so the timer itself issues no
     * syscall and is not charged to the filter under test. */
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e9 + ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <nr> <iterations> [arg0]\n", argv[0]);
        return 2;
    }
    long nr = strtol(argv[1], NULL, 0);
    long iters = strtol(argv[2], NULL, 0);
    long arg0 = argc > 3 ? strtol(argv[3], NULL, 0) : 0;
    if (iters <= 0) return 2;

    /* Warm-up: fault in code/stack pages and settle the CPU frequency so the
     * first timed iterations are not outliers. */
    for (long i = 0; i < iters / 10 + 1; i++) syscall(nr, arg0);

    double t0 = now_ns();
    for (long i = 0; i < iters; i++) {
        /* The return value is ignored on purpose: the probe may be a denied
         * syscall that returns -ENOSYS, and the *cost* is what we measure. */
        syscall(nr, arg0);
    }
    double t1 = now_ns();
    printf("ns_per_call=%.2f\n", (t1 - t0) / iters);
    return 0;
}

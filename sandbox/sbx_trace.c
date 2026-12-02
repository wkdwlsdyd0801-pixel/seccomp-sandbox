/*
 * sbx_trace - record which syscalls a workload actually makes (ptrace profiler).
 *
 *   usage: sbx_trace <out.txt> <program> [args...]
 *
 * Output (one fact per line, parsed by seccomplab/profile.py):
 *   arch <hex>             a syscall entered with a non-x86_64 ABI (e.g. int 0x80)
 *   nr <num> <count>       syscall <num> was entered <count> times
 *   arg <num> <idx> <hex>  a distinct value seen in argument <idx> of <num>
 *   exit <code>            exit status of the initial process (128+sig if killed)
 *
 * WHY ptrace and not SECCOMP_RET_LOG: RET_LOG writes to the kernel audit log,
 * which needs root (or CAP_AUDIT_READ) to read back and is rate-limited.
 * ptrace works unprivileged on our own child and sees every thread and fork.
 *
 * WHY PTRACE_GET_SYSCALL_INFO (Linux >= 5.3): the kernel tells us directly
 * whether a stop is a syscall entry or exit and gives nr/args/arch, so we
 * never have to track the entry/exit toggle per thread ourselves (a classic
 * source of off-by-one bugs once signals and execve stops interleave).
 *
 * This is a profiler, not a security boundary: the traced workload is trusted
 * to be representative.  Anything it does not exercise will be denied later.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h> /* glibc >= 2.31: struct __ptrace_syscall_info */
#include <sys/wait.h>
#include <unistd.h>

#define MAX_NR 512   /* x86_64 syscall numbers are < 512 today */
#define MAX_VALS 16  /* distinct values kept per watched argument */

static unsigned long counts[MAX_NR];
static uint32_t foreign_arch; /* first non-x86_64 arch seen, 0 if none */
/* WHY: the tracer's own child runs raise()/execvp() glue before the workload
 * exists.  Recording only after the first PTRACE_EVENT_EXEC keeps those
 * syscalls out of the profile (they would become needless allowlist entries). */
static int exec_seen;

/* Arguments worth profiling because the policies filter on them:
 * socket(domain), clone(flags), mmap/mprotect(prot). */
struct watch { int nr, idx, n; uint64_t vals[MAX_VALS]; };
static struct watch watches[] = {
    {41, 0, 0, {0}},  /* socket domain */
    {56, 0, 0, {0}},  /* clone flags */
    {9, 2, 0, {0}},   /* mmap prot */
    {10, 2, 0, {0}},  /* mprotect prot */
};
#define NWATCH (sizeof watches / sizeof watches[0])

static void record(const struct __ptrace_syscall_info *si) {
    if (si->arch != AUDIT_ARCH_X86_64) {
        /* WHY: a compat syscall's number means something else entirely;
         * counting it as x86_64 would allowlist the wrong syscall. */
        if (!foreign_arch) foreign_arch = si->arch;
        return;
    }
    uint64_t nr = si->entry.nr;
    if (nr >= MAX_NR) return;  /* x32 bit set or bogus: never allowlisted */
    counts[nr]++;
    for (size_t w = 0; w < NWATCH; w++) {
        struct watch *wt = &watches[w];
        if (wt->nr != (int)nr) continue;
        uint64_t v = si->entry.args[wt->idx];
        int seen = 0;
        for (int i = 0; i < wt->n; i++) seen |= wt->vals[i] == v;
        if (!seen && wt->n < MAX_VALS) wt->vals[wt->n++] = v;
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <out.txt> <program> [args...]\n", argv[0]);
        return 2;
    }
    pid_t child = fork();
    if (child < 0) { perror("fork"); return 2; }
    if (child == 0) {
        /* WHY stop before exec: gives the parent time to set options, so the
         * very first syscall of the workload (execve itself) is recorded. */
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) { perror("PTRACE_TRACEME"); _exit(126); }
        raise(SIGSTOP);
        execvp(argv[2], &argv[2]);
        perror("execvp");
        _exit(127);
    }

    int status;
    if (waitpid(child, &status, 0) < 0 || !WIFSTOPPED(status)) {
        fprintf(stderr, "child did not stop\n");
        return 2;
    }
    /* TRACESYSGOOD: syscall stops show up as SIGTRAP|0x80, distinct from real
     * SIGTRAPs.  TRACECLONE/FORK/VFORK: follow every thread and child process,
     * otherwise a multi-threaded workload would be under-profiled.
     * EXITKILL: if the tracer dies, the workload dies with it. */
    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK |
                PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, child, 0, opts) != 0) { perror("PTRACE_SETOPTIONS"); return 2; }
    ptrace(PTRACE_SYSCALL, child, 0, 0);

    int exit_code = 0;
    for (;;) {
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) {
            if (errno == EINTR) continue;
            break;  /* ECHILD: every traced task is gone */
        }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (pid == child)
                exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            continue;
        }
        int sig = 0;
        if (WSTOPSIG(status) == (SIGTRAP | 0x80)) {
            struct __ptrace_syscall_info si;
            if (exec_seen && ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof si, &si) > 0 &&
                si.op == PTRACE_SYSCALL_INFO_ENTRY)
                record(&si);
        } else if (status >> 16) {
            /* ptrace event stop (clone/fork/exec): not a signal, swallow it.
             * The workload's own execve entered before this stop, so count it
             * here: the sandbox loader always needs execve to start it. */
            if ((status >> 16) == PTRACE_EVENT_EXEC && !exec_seen) {
                exec_seen = 1;
                counts[59]++;
            }
        } else if (WSTOPSIG(status) != SIGSTOP) {
            /* WHY re-inject: real signals must still reach the workload or its
             * behaviour (and thus its profile) changes.  SIGSTOP is dropped:
             * it is the stop ptrace auto-attach puts on every new child. */
            sig = WSTOPSIG(status);
        }
        ptrace(PTRACE_SYSCALL, pid, 0, sig);
    }

    FILE *out = fopen(argv[1], "w");
    if (!out) { perror("open output"); return 2; }
    if (foreign_arch) fprintf(out, "arch %x\n", foreign_arch);
    for (int nr = 0; nr < MAX_NR; nr++)
        if (counts[nr]) fprintf(out, "nr %d %lu\n", nr, counts[nr]);
    for (size_t w = 0; w < NWATCH; w++)
        for (int i = 0; i < watches[w].n; i++)
            fprintf(out, "arg %d %d %llx\n", watches[w].nr, watches[w].idx,
                    (unsigned long long)watches[w].vals[i]);
    fprintf(out, "exit %d\n", exit_code);
    fclose(out);
    /* Propagate the workload's status so scripts notice a broken run. */
    return exit_code;
}

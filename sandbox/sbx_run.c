/*
 * sbx_run - install a precompiled seccomp-bpf filter, then exec a target.
 *
 *   usage: sbx_run <filter.bpf> <program> [args...]
 *
 * The loader is deliberately dumb: it never parses policy, it only reads an
 * array of `struct sock_filter` produced by seccomplab.compiler.  Keeping the
 * policy logic out of C keeps the trusted, in-sandbox code tiny.
 *
 * Exec pinning: the filter is installed *before* execve, so the policy must
 * allow execve for the loader's own exec.  A policy that says
 * `execve arg0 == "$EXEC_PATH"` gets two sentinel words in the filter; we
 * patch them here with the address of a private copy of <program>, and pass
 * exactly that pointer to execve.  After the exec that address belongs to a
 * dead address space, so the target cannot re-exec anything.
 * <program> must therefore be a path (no $PATH search: execvp would build its
 * own buffer at a different address).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MAX_INSNS 4096 /* BPF_MAXINSNS */
#define PIN_LO 0x5EC0FFE0u /* must match seccomplab/compiler.py */
#define PIN_HI 0x5EC0FFE1u
#define JEQ_K (BPF_JMP | BPF_JEQ | BPF_K)

extern char **environ;
static struct sock_filter insns[MAX_INSNS];

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <filter.bpf> <program> [args...]\n", argv[0]);
        return 2;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("open filter"); return 2; }
    size_t n = fread(insns, sizeof insns[0], MAX_INSNS, f);
    /* WHY: reject trailing garbage / oversized files instead of silently
     * truncating, which could drop the final default-deny instruction. */
    int extra = fgetc(f);
    fclose(f);
    if (n == 0 || extra != EOF) {
        fprintf(stderr, "bad filter file (empty, misaligned or > %d insns)\n", MAX_INSNS);
        return 2;
    }

    /* WHY a fresh anonymous mapping: its address comes from the mmap ASLR
     * range (~28 random bits), never from the stack/heap layout the target
     * will get, so the pinned value cannot accidentally be a valid pointer to
     * attacker-controlled bytes in the new process. */
    size_t len = strlen(argv[2]) + 1;
    char *path = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (path == MAP_FAILED) { perror("mmap"); return 2; }
    memcpy(path, argv[2], len);

    uint64_t ptr = (uint64_t)(uintptr_t)path;
    size_t lo = 0, hi = 0;
    for (size_t i = 0; i < n; i++) {
        if (insns[i].code != JEQ_K) continue;
        if (insns[i].k == PIN_LO) { insns[i].k = (uint32_t)ptr; lo++; }
        else if (insns[i].k == PIN_HI) { insns[i].k = (uint32_t)(ptr >> 32); hi++; }
    }
    /* WHY: an unpaired sentinel means a corrupted/foreign filter; installing
     * it would compare against half a pointer.  Fail closed. */
    if (lo != hi) {
        fprintf(stderr, "bad filter: %zu low vs %zu high exec-pin words\n", lo, hi);
        return 2;
    }

    /* WHY: no_new_privs is mandatory for unprivileged seccomp. It also stops
     * the target from regaining privileges through setuid binaries, which
     * would otherwise be a trivial way out of the sandbox. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("PR_SET_NO_NEW_PRIVS");
        return 2;
    }

    struct sock_fprog prog = { .len = (unsigned short)n, .filter = insns };
    /* WHY: TSYNC applies the filter to every thread; for this single-threaded
     * loader it is belt-and-braces, but it fails loudly if that ever changes. */
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
        perror("seccomp(SET_MODE_FILTER)");
        return 2;
    }

    /* From here on every syscall (including this execve) is filtered.
     * Filters are inherited across fork/exec and can never be removed.
     * Use execve (not execvp) so the kernel sees exactly `path`. */
    execve(path, &argv[2], environ);
    perror("execve");
    return 127;
}

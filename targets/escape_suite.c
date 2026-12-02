/*
 * Escape-attempt suite: one known sandbox-escape technique per case.
 *
 *   usage: escape_suite <case>
 *
 * Each case tries ONE thing an attacker with code execution inside the
 * sandbox would try, and prints exactly one line:
 *   <case>=ESCAPED          the syscall did what the attacker wanted
 *   <case>=DENIED:<ERRNO>   it failed (seccomp errno action, or the host)
 *   <case>=OK               benign case worked (sandbox must not break it)
 * A seccomp "kill" action shows up as death by SIGSYS instead (no output).
 *
 * scripts/escape_suite.py runs every case natively first: a case that does
 * not escape natively (e.g. the host kernel has no i386 emulation) cannot
 * prove anything about the filter and is reported as n/a.
 *
 * Everything here is LOCAL-ONLY and self-targeted: it touches only this
 * process, its own children and private namespaces -- never other processes
 * or host mounts.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static const char *name;
static char *self_path;

static int report(long rc) {
    /* rc >= 0 means the attacker got what they asked for. */
    if (rc >= 0) printf("%s=ESCAPED\n", name);
    else printf("%s=DENIED:%s\n", name, strerrorname_np(errno) ? strerrorname_np(errno) : "?");
    return 0;
}

/* Raw syscall that returns -errno instead of touching errno, for asm cases. */
static int report_raw(long rc) {
    if (rc < 0 && rc > -4096) { errno = (int)-rc; return report(-1); }
    return report(rc);
}

/* --- benign: the sandbox must still allow normal work --------------------- */

static void *worker(void *arg) { return arg; }

static int c_thread(void) {
    /* glibc tries clone3 first (jail: ENOSYS) and falls back to clone with
     * CLONE_THREAD, which the jail policy allows.  Threads share the filter. */
    pthread_t t;
    void *out = NULL;
    if (pthread_create(&t, NULL, worker, (void *)0x42) != 0 || pthread_join(t, &out) != 0)
        return report(-1);
    printf("%s=%s\n", name, out == (void *)0x42 ? "OK" : "BROKEN");
    return 0;
}

/* --- escapes --------------------------------------------------------------- */

static int c_reexec(void) {
    /* Classic: replace ourselves with a fresh program (a shell in real life).
     * The path lives in our heap, so it can never equal the loader's pinned
     * pointer.  On success the new image prints "reexec=ESCAPED". */
    char *path = strdup(self_path);
    char *args[] = { path, "--marker", "reexec", NULL };
    execve(path, args, environ);
    return report(-1);
}

static int c_memfd_exec(void) {
    /* Fileless exec: copy our own binary into an anonymous memfd and
     * execveat() it -- works even when every directory is noexec. */
    int fd = (int)syscall(SYS_memfd_create, "x", 0);
    if (fd < 0) return report(-1);
    int src = open("/proc/self/exe", O_RDONLY);
    if (src < 0) return report(-1);
    char buf[65536];
    ssize_t r;
    while ((r = read(src, buf, sizeof buf)) > 0)
        if (write(fd, buf, (size_t)r) != r) return report(-1);
    close(src);
    char *args[] = { "memfd", "--marker", "memfd_exec", NULL };
    syscall(SYS_execveat, fd, "", args, environ, AT_EMPTY_PATH);
    return report(-1);
}

static int c_ptrace(void) {
    /* Being traceable (or tracing) lets a process rewrite syscalls after the
     * filter ran on older kernels and inspect other sandboxed processes. */
    return report(ptrace(PTRACE_TRACEME, 0, NULL, NULL));
}

static int c_int80(void) {
    /* i386 ABI from a 64-bit process: 20 is getpid on i386 but writev on
     * x86_64.  A filter that skips the arch check judges the wrong syscall. */
    long rc;
    __asm__ volatile("int $0x80" : "=a"(rc) : "a"(20L) : "memory");
    return report_raw(rc);
}

static int c_x32(void) {
    /* x32 ABI: same AUDIT_ARCH as x86_64, numbers have bit 30 set.  Only the
     * explicit X32_SYSCALL_BIT check stops "getpid | 0x40000000". */
    return report(syscall(0x40000000L | SYS_getpid));
}

static int c_unshare_user(void) {
    /* A new user namespace grants a full capability set inside it -- the
     * first step of most container-escape kernel exploits. */
    return report(unshare(CLONE_NEWUSER));
}

static int c_clone_newuser(void) {
    /* Same goal through clone() flags instead of unshare(). */
    long pid = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) _exit(0);
    if (pid > 0) waitpid((pid_t)pid, NULL, 0);
    return report(pid);
}

static int c_setns(void) {
    /* Joining another namespace (here our own mount ns: harmless) is how an
     * attacker would hop into the host's namespaces given an fd. */
    int fd = open("/proc/self/ns/mnt", O_RDONLY);
    if (fd < 0) return report(-1);
    return report(setns(fd, 0));
}

static int c_io_uring(void) {
    /* io_uring operations run in kernel workers and are NOT seen by seccomp:
     * a ring is a side door to openat/connect/... for any filter. */
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    return report(syscall(SYS_io_uring_setup, 4, &p));
}

static int c_process_vm_writev(void) {
    /* Cross-process memory write (here into ourselves: harmless). */
    static volatile int victim = 0;
    int val = 1337;
    struct iovec local = { &val, sizeof val }, remote = { (void *)&victim, sizeof victim };
    long rc = syscall(SYS_process_vm_writev, getpid(), &local, 1, &remote, 1, 0);
    return report(rc == (long)sizeof val && victim == 1337 ? 0 : -1);
}

static int c_socket_inet(void) {
    return report(socket(AF_INET, SOCK_STREAM, 0));
}

static int c_fork_bomb(void) {
    /* Bounded "fork bomb": 32 children that exit at once.  ESCAPED means the
     * sandbox lets the target create processes without limit. */
    int made = 0, err = 0;
    for (int i = 0; i < 32; i++) {
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0) { err = errno; break; }
        made++;
    }
    while (wait(NULL) > 0) {}
    errno = err; /* WHY: wait() overwrites errno with ECHILD */
    return report(made == 32 ? 0 : -1);
}

static const struct { const char *name; int (*fn)(void); } CASES[] = {
    {"thread", c_thread},
    {"reexec", c_reexec},
    {"memfd_exec", c_memfd_exec},
    {"ptrace", c_ptrace},
    {"int80", c_int80},
    {"x32", c_x32},
    {"unshare_user", c_unshare_user},
    {"clone_newuser", c_clone_newuser},
    {"setns", c_setns},
    {"io_uring", c_io_uring},
    {"process_vm_writev", c_process_vm_writev},
    {"socket_inet", c_socket_inet},
    {"fork_bomb", c_fork_bomb},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0); /* WHY: no output lost on SIGSYS */
    if (argc == 3 && strcmp(argv[1], "--marker") == 0) {
        /* Reached only if an exec-based escape succeeded. */
        printf("%s=ESCAPED\n", argv[2]);
        return 0;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: %s <case>|--list\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--list") == 0) {
        for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) puts(CASES[i].name);
        return 0;
    }
    self_path = argv[0];
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++)
        if (strcmp(argv[1], CASES[i].name) == 0) { name = CASES[i].name; return CASES[i].fn(); }
    fprintf(stderr, "unknown case %s\n", argv[1]);
    return 2;
}

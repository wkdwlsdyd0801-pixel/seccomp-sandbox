/* Argument-filter probe: under policies/net_unix.json an AF_UNIX socket must
 * succeed while AF_INET must fail with EAFNOSUPPORT (not kill), and a
 * "dirty" upper half on the domain argument must not sneak AF_INET through. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static void probe(const char *name, long domain) {
    /* Raw syscall so we control all 64 bits of the argument register. */
    long fd = syscall(SYS_socket, domain, SOCK_STREAM, 0);
    printf("%s=%s\n", name, fd >= 0 ? "ok" : (errno == EAFNOSUPPORT ? "EAFNOSUPPORT" : "other"));
}

int main(void) {
    probe("unix", AF_UNIX);
    probe("inet", AF_INET);
    /* WHY: the kernel truncates socket()'s int domain to 32 bits, so this is
     * AF_INET to the kernel; a 64-bit compare in the filter would see a
     * different value.  The policy uses width 32, so it must be denied. */
    probe("inet_dirty_hi", (0xdeadL << 32) | AF_INET);
    return 0;
}

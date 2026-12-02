/* W^X escape attempts (built -static, because the dynamic loader itself
 * needs PROT_EXEC mmaps).  A JIT-spraying or shellcode-loading attacker
 * needs memory that is both writable and executable, at least in turn. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static const char *res(int ok) { return ok ? "ALLOWED" : (errno == EACCES ? "EACCES" : "other"); }

int main(void) {
    /* 1) Ask for RWX directly. */
    void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("mmap_rwx=%s\n", res(rwx != MAP_FAILED));

    /* 2) Write first, flip to executable later (the usual JIT pattern). */
    void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("mmap_rw=%s\n", res(rw != MAP_FAILED));
    if (rw != MAP_FAILED) {
        memset(rw, 0xc3, 16); /* "ret" opcodes: harmless stand-in for shellcode */
        printf("mprotect_rx=%s\n", res(mprotect(rw, 4096, PROT_READ | PROT_EXEC) == 0));
    }
    return 0;
}

"""x86_64 syscall name -> number table (subset used by the policies).

Kept as plain data instead of parsing kernel headers at runtime so the
compiler is deterministic and works on any host (including CI runners
without kernel headers).  Numbers come from arch/x86/entry/syscalls/
syscall_64.tbl and never change once assigned (Linux ABI guarantee).
"""

X86_64 = {
    "read": 0, "write": 1, "open": 2, "close": 3, "stat": 4, "fstat": 5,
    "lstat": 6, "poll": 7, "lseek": 8, "mmap": 9, "mprotect": 10,
    "munmap": 11, "brk": 12, "rt_sigaction": 13, "rt_sigprocmask": 14,
    "rt_sigreturn": 15, "ioctl": 16, "pread64": 17, "pwrite64": 18,
    "readv": 19, "writev": 20, "access": 21, "pipe": 22, "sched_yield": 24,
    "madvise": 28, "dup": 32, "dup2": 33, "nanosleep": 35, "getpid": 39,
    "socket": 41, "connect": 42, "accept": 43, "sendto": 44, "recvfrom": 45,
    "bind": 49, "listen": 50, "clone": 56, "fork": 57, "vfork": 58,
    "execve": 59, "exit": 60, "wait4": 61, "kill": 62, "uname": 63,
    "fcntl": 72, "getcwd": 79, "chdir": 80, "rename": 82, "mkdir": 83,
    "unlink": 87, "readlink": 89, "chmod": 90, "getuid": 102, "getgid": 104,
    "ptrace": 101, "geteuid": 107, "getegid": 108, "setuid": 105,
    "getppid": 110, "sigaltstack": 131, "personality": 135, "prctl": 157,
    "arch_prctl": 158, "chroot": 161, "mount": 165, "umount2": 166,
    "gettid": 186, "tkill": 200, "futex": 202, "getdents64": 217,
    "set_tid_address": 218, "clock_gettime": 228, "clock_nanosleep": 230,
    "exit_group": 231, "tgkill": 234, "openat": 257, "mkdirat": 258,
    "newfstatat": 262, "unlinkat": 263, "readlinkat": 267, "unshare": 272,
    "set_robust_list": 273, "pipe2": 293, "prlimit64": 302, "setns": 308,
    "process_vm_readv": 310, "process_vm_writev": 311, "seccomp": 317,
    "getrandom": 318, "memfd_create": 319, "bpf": 321, "execveat": 322,
    "userfaultfd": 323, "statx": 332, "rseq": 334, "io_uring_setup": 425,
    "io_uring_enter": 426, "io_uring_register": 427, "clone3": 435,
    "close_range": 436, "openat2": 437, "pidfd_open": 434,
    "faccessat2": 439,
    # Added for the profiler: common in real workloads (ls, sh, python).
    "getrlimit": 97, "umask": 95, "sysinfo": 99, "fchdir": 81, "fchmod": 91,
    "fchown": 93, "setpgid": 109, "getpgrp": 111, "getresuid": 118,
    "getresgid": 120, "statfs": 137, "fstatfs": 138, "fadvise64": 221,
    "epoll_wait": 232, "epoll_ctl": 233, "pselect6": 270, "ppoll": 271,
    "eventfd2": 290, "epoll_create1": 291, "dup3": 292, "socketpair": 53,
    "setsockopt": 54, "getsockopt": 55, "getsockname": 51, "getpeername": 52,
    "sendmsg": 46, "recvmsg": 47, "shutdown": 48, "fsync": 74, "ftruncate": 77,
}


def number(name: str) -> int:
    try:
        return X86_64[name]
    except KeyError:
        raise KeyError(f"unknown syscall '{name}' (add it to seccomplab/syscalls.py)") from None

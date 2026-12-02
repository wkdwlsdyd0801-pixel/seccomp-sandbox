"""Milestone 4: ptrace profiler -> generated minimal policy -> over-permission.

Unit tests run anywhere (emulator); kernel tests need x86_64 Linux, the built
binaries and ptrace permission (some CI sandboxes forbid it).
"""

import platform
import signal
import subprocess
from pathlib import Path

import pytest

from seccomplab import bpf
from seccomplab.compiler import PIN_VALUE, compile_policy, resolve
from seccomplab.emulate import run
from seccomplab.profile import Profile, generate, overpermission, parse_trace, run_under, trace, validate

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
WRITE, EXIT_GROUP, EXECVE, SOCKET, CLONE, CLONE3, MMAP = 1, 231, 59, 41, 56, 435, 9
CLONE_THREAD, CLONE_NEWUSER, SIGCHLD = 0x10000, 0x10000000, 17
EACCES, EPERM, ENOSYS, EAFNOSUPPORT = 13, 1, 38, 97


def prof(counts, args=None):
    return Profile(counts=dict(counts), args={k: set(v) for k, v in (args or {}).items()})


def compiled(p: Profile):
    return compile_policy(resolve(generate(p)))


# --- parsing / generation (no kernel) ---------------------------------------

def test_parse_trace_format():
    p = parse_trace("nr 1 3\nnr 231 1\narg 41 0 1\narg 41 0 a\narch 40000003\nexit 7\n")
    assert p.counts == {1: 3, 231: 1}
    assert p.args[(41, 0)] == {1, 10}
    assert p.foreign_arch == 0x40000003 and p.exit == 7


def test_parse_trace_rejects_garbage():
    with pytest.raises(ValueError):
        parse_trace("bogus 1\n")


def test_generated_policy_allows_exactly_what_was_seen():
    prog = compiled(prof({WRITE: 1, EXIT_GROUP: 1, EXECVE: 1}))
    assert run(prog, WRITE).action == bpf.RET_ALLOW
    assert run(prog, 0).action == bpf.RET_KILL_PROCESS  # read was never used
    assert run(prog, 101).action == bpf.RET_KILL_PROCESS  # ptrace


def test_single_exec_is_pinned_multiple_execs_are_not():
    once = compiled(prof({EXECVE: 1, EXIT_GROUP: 1}))
    assert run(once, EXECVE, (PIN_VALUE,)).action == bpf.RET_ALLOW
    assert run(once, EXECVE, (0x7FFF0000,)).action == bpf.RET_KILL_PROCESS
    twice = compiled(prof({EXECVE: 2, EXIT_GROUP: 1}))
    assert run(twice, EXECVE, (0x7FFF0000,)).action == bpf.RET_ALLOW


def test_socket_limited_to_observed_families_32bit():
    prog = compiled(prof({SOCKET: 2, EXECVE: 1}, {(SOCKET, 0): {1}}))
    assert run(prog, SOCKET, (1,)).action == bpf.RET_ALLOW
    assert run(prog, SOCKET, (2,)).action == bpf.RET_ERRNO | EAFNOSUPPORT
    # Garbage in the upper half is ignored by the kernel, so it must be here too.
    assert run(prog, SOCKET, ((0xDEAD << 32) | 2,)).action == bpf.RET_ERRNO | EAFNOSUPPORT


def test_threads_only_workload_gets_thread_only_clone_and_no_clone3():
    prog = compiled(prof({CLONE3: 1, EXECVE: 1}))
    assert run(prog, CLONE3).action == bpf.RET_ERRNO | ENOSYS
    assert run(prog, CLONE, (0x3D0F00,)).action == bpf.RET_ALLOW        # glibc thread flags
    assert run(prog, CLONE, (SIGCHLD,)).action == bpf.RET_ERRNO | EPERM  # fork
    assert run(prog, CLONE, (0x3D0F00 | CLONE_NEWUSER,)).action == bpf.RET_ERRNO | EPERM


def test_forking_workload_may_fork_but_never_unshare():
    prog = compiled(prof({CLONE: 2, EXECVE: 2}, {(CLONE, 0): {0x1200011}}))
    assert run(prog, CLONE, (0x1200011,)).action == bpf.RET_ALLOW
    assert run(prog, CLONE, (SIGCHLD | CLONE_NEWUSER,)).action == bpf.RET_ERRNO | EPERM


def test_wx_enforced_only_if_never_used():
    static = compiled(prof({MMAP: 3, EXECVE: 1}, {(MMAP, 2): {1, 3}}))
    assert run(static, MMAP, (0, 0, 3)).action == bpf.RET_ALLOW
    assert run(static, MMAP, (0, 0, 7)).action == bpf.RET_ERRNO | EACCES
    dynamic = compiled(prof({MMAP: 3, EXECVE: 1}, {(MMAP, 2): {1, 5}}))
    assert run(dynamic, MMAP, (0, 0, 7)).action == bpf.RET_ALLOW


def test_overpermission_counts_unused_and_missing():
    pol = resolve({"allow": ["read", "write", "ptrace"]})
    r = overpermission(pol, prof({0: 1, 1: 1, 231: 1}))
    assert r["allowed"] == 3 and r["used"] == 2
    assert r["unused"] == [101] and r["missing"] == [231]


# --- kernel end-to-end -------------------------------------------------------

def _can_trace() -> bool:
    if platform.machine() != "x86_64" or not (BUILD / "sbx_trace").exists():
        return False
    return subprocess.run([BUILD / "sbx_trace", "/dev/null", "true"]).returncode == 0


kernel = pytest.mark.skipif(not _can_trace(), reason="needs x86_64, `make -f build.mk all` and ptrace")


@kernel
def test_trace_hello_records_its_syscalls():
    p = trace([str(BUILD / "hello")])
    assert {WRITE, EXIT_GROUP, EXECVE} <= p.syscalls
    assert p.counts[EXECVE] == 1 and p.exit == 0
    # The tracer's own pre-exec glue (raise -> tgkill) must not leak in.
    assert 234 not in p.syscalls


@kernel
def test_trace_follows_threads():
    p = trace([str(BUILD / "escape_suite"), "thread"])
    assert 202 in p.syscalls  # futex from pthread_join, made by the new thread pair


@kernel
@pytest.mark.parametrize("cmd", [["hello"], ["escape_suite", "thread"]])
def test_generated_policy_runs_workload_unchanged(cmd):
    cmd = [str(BUILD / cmd[0]), *cmd[1:]]
    assert validate(generate(trace(cmd)), cmd)


@kernel
def test_generated_policy_still_kills_escapes():
    pol = generate(trace([str(BUILD / "hello")]))
    r = run_under(pol, [str(BUILD / "escape_socket")])
    assert r.returncode == -signal.SIGSYS

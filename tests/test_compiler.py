"""Pure-Python tests: run anywhere (no seccomp support needed)."""

import pytest

from seccomplab import bpf
from seccomplab.compiler import compile_policy
from seccomplab.emulate import run


def emulate(prog, nr, arch=bpf.AUDIT_ARCH_X86_64):
    return run(prog, nr, arch=arch).action


POLICY = {"allow": ["read", "write", "exit_group"], "default": "errno"}


def test_allowlisted_syscalls_pass():
    prog = compile_policy(POLICY)
    for nr in (0, 1, 231):
        assert emulate(prog, nr) == bpf.RET_ALLOW


def test_unlisted_syscall_gets_default():
    prog = compile_policy(POLICY)
    assert emulate(prog, 41) == bpf.RET_ERRNO | 1  # socket


def test_foreign_arch_is_killed():
    # i386 (AUDIT_ARCH_I386) syscall 4 is write; must still be killed.
    prog = compile_policy(POLICY)
    assert emulate(prog, 4, arch=0x40000003) == bpf.RET_KILL_PROCESS


def test_x32_abi_is_killed():
    prog = compile_policy(POLICY)
    assert emulate(prog, bpf.X32_SYSCALL_BIT | 1) == bpf.RET_KILL_PROCESS


def test_output_is_deterministic():
    a = bpf.assemble(compile_policy(POLICY))
    b = bpf.assemble(compile_policy({"allow": ["write", "exit_group", "read", "read"], "default": "errno"}))
    assert a == b


def test_roundtrip_pack():
    prog = compile_policy(POLICY)
    assert bpf.disassemble(bpf.assemble(prog)) == prog


def test_unknown_syscall_rejected():
    with pytest.raises(KeyError):
        compile_policy({"allow": ["not_a_syscall"]})

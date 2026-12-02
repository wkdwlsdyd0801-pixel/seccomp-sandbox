"""Milestone 2: argument filters, per-rule actions, presets and BST layout.

All checks run the generated program in the userspace emulator, so they
work on any OS; tests/test_sandbox.py repeats the key ones in a real kernel.
"""

import json
import random
from pathlib import Path

import pytest

from seccomplab import bpf
from seccomplab.compiler import compile_policy, load_policy, resolve
from seccomplab.emulate import run

POLICIES = Path(__file__).resolve().parent.parent / "policies"
ERR = bpf.RET_ERRNO
SOCKET, MMAP, MPROTECT, CLONE, PTRACE = 41, 9, 10, 56, 101


def act(prog, nr, *args):
    return run(prog, nr, args).action


# --- argument conditions ----------------------------------------------------

def test_eq_rule_then_errno_fallback():
    prog = compile_policy(load_policy(POLICIES / "net_unix.json"))
    assert act(prog, SOCKET, 1, 1, 0) == bpf.RET_ALLOW          # AF_UNIX
    assert act(prog, SOCKET, 2, 1, 0) == ERR | 97               # AF_INET -> EAFNOSUPPORT
    assert act(prog, 0) == bpf.RET_ALLOW                        # inherited read
    assert act(prog, 59 + 1000) == bpf.RET_KILL_PROCESS        # unknown -> default kill


def test_width32_ignores_dirty_upper_half():
    prog = compile_policy(load_policy(POLICIES / "net_unix.json"))
    # Kernel sees AF_INET here; the filter must too.
    assert act(prog, SOCKET, (0xDEAD << 32) | 2) == ERR | 97


def test_ne_width64_vs_width32():
    # The pitfall the 'width' option exists for: "anything but AF_INET".
    def pol(width):
        return {"default": "errno", "rules": [{"syscall": "socket", "action": "allow",
                "args": [{"index": 0, "op": "ne", "value": "AF_INET", "width": width}]}]}
    dirty = (1 << 32) | 2
    assert act(compile_policy(pol(64)), SOCKET, dirty) == bpf.RET_ALLOW   # bypass!
    assert act(compile_policy(pol(32)), SOCKET, dirty) == ERR | 1         # closed
    assert act(compile_policy(pol(32)), SOCKET, 10) == bpf.RET_ALLOW      # AF_INET6 ok


def test_masked_eq_blocks_exec_bit_only():
    prog = compile_policy(load_policy(POLICIES / "wx_guard.json"))
    assert act(prog, MMAP, 0, 4096, 3) == bpf.RET_ALLOW         # RW
    assert act(prog, MMAP, 0, 4096, 7) == ERR | 13              # RWX
    assert act(prog, MPROTECT, 0, 4096, 5) == ERR | 13          # RX
    assert act(prog, MPROTECT, 0, 4096, 1) == bpf.RET_ALLOW     # R (relro)


def test_masked_eq_clone_namespaces():
    prog = compile_policy(load_policy(POLICIES / "container_like.json"))
    thread_flags = 0x3D0F00  # CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|...
    assert act(prog, CLONE, thread_flags) == bpf.RET_ALLOW
    assert act(prog, CLONE, thread_flags | 0x10000000) == ERR | 1   # +CLONE_NEWUSER
    assert act(prog, PTRACE) == ERR | 1
    assert act(prog, 435) == ERR | 38                               # clone3 -> ENOSYS


def test_multiple_conditions_are_anded():
    p = {"rules": [{"syscall": "mprotect", "action": "allow", "args": [
        {"index": 1, "op": "eq", "value": 4096},
        {"index": 2, "op": "eq", "value": 1}]}], "default": "errno:EINVAL"}
    prog = compile_policy(p)
    assert act(prog, MPROTECT, 0, 4096, 1) == bpf.RET_ALLOW
    assert act(prog, MPROTECT, 0, 8192, 1) == ERR | 22
    assert act(prog, MPROTECT, 0, 4096, 3) == ERR | 22


def test_eq_compares_full_64_bits_by_default():
    p = {"rules": [{"syscall": "read", "args": [{"index": 2, "value": 1 << 40}]}], "default": "errno"}
    prog = compile_policy(p)
    assert act(prog, 0, 0, 0, 1 << 40) == bpf.RET_ALLOW
    assert act(prog, 0, 0, 0, 0) == ERR | 1  # low words equal, high differs


# --- actions and validation -------------------------------------------------

@pytest.mark.parametrize("spec,expected", [
    ("errno:EACCES", ERR | 13), ("errno:0x16", ERR | 22), ("trap", bpf.RET_TRAP),
    ("log", bpf.RET_LOG), ("kill_thread", bpf.RET_KILL_THREAD)])
def test_action_specs(spec, expected):
    prog = compile_policy({"allow": ["read"], "default": spec})
    assert act(prog, 1) == expected


@pytest.mark.parametrize("bad", [
    {"allow": ["read"], "default": "errno:0"},
    {"allow": ["read"], "default": "explode"},
    {"allow": ["read"], "rules": [{"syscall": "read"}]},
    {"rules": [{"syscall": "read", "args": [{"index": 6, "value": 0}]}]},
    {"rules": [{"syscall": "read", "args": [{"index": 0, "op": "masked_eq", "mask": 1, "value": 2}]}]},
    {"allow": []},
])
def test_invalid_policies_rejected(bad):
    with pytest.raises((ValueError, KeyError)):
        compile_policy(bad)


# --- presets / inheritance --------------------------------------------------

def test_extends_overrides_and_removes(tmp_path):
    (tmp_path / "base.json").write_text(json.dumps(
        {"default": "kill", "allow": ["read", "write", "execve", "socket"]}))
    (tmp_path / "child.json").write_text(json.dumps({
        "extends": "base", "default": "errno", "remove": ["execve"],
        "rules": [{"syscall": "socket", "args": [{"index": 0, "value": 1, "width": 32}]}]}))
    prog = compile_policy(load_policy(tmp_path / "child.json"))
    assert act(prog, 0) == bpf.RET_ALLOW
    assert act(prog, 59) == ERR | 1            # removed -> child's default
    assert act(prog, SOCKET, 2) == ERR | 1     # child's rule replaced parent allow
    assert act(prog, SOCKET, 1) == bpf.RET_ALLOW


def test_extends_cycle_detected(tmp_path):
    (tmp_path / "a.json").write_text(json.dumps({"extends": "b", "allow": ["read"]}))
    (tmp_path / "b.json").write_text(json.dumps({"extends": "a", "allow": ["write"]}))
    with pytest.raises(ValueError, match="cycle"):
        load_policy(tmp_path / "a.json")


def test_all_shipped_policies_compile():
    for path in POLICIES.glob("*.json"):
        assert len(compile_policy(load_policy(path))) <= bpf.MAX_INSNS


# --- layout: BST vs linear, long jumps --------------------------------------

def _big_policy():
    # 330 syscalls, a few with argument rules scattered through the range:
    # long enough that conditional jumps exceed 255 and need trampolines.
    rules = [{"syscall": n, "args": [{"index": 0, "value": n}]} for n in (5, 150, 300)]
    rules += [{"syscall": n, "action": "errno:EPERM"} for n in (5, 150, 300)]
    allow = [n for n in range(330) if n not in (5, 150, 300) and n % 7]
    return resolve({"default": "errno:ENOSYS", "allow": allow, "rules": rules})


def test_bst_and_linear_agree_everywhere():
    pol = _big_policy()
    lin, bst = compile_policy(pol, layout="linear"), compile_policy(pol, layout="bst")
    rnd = random.Random(1)
    for nr in range(0, 460):
        a0 = rnd.choice([nr, nr + 1, 0])
        assert run(lin, nr, (a0,)).action == run(bst, nr, (a0,)).action, nr


def test_long_programs_link_with_trampolines():
    prog = compile_policy(_big_policy(), layout="linear")
    assert any(i.code == bpf.JA for i in prog)             # trampolines were needed
    assert bpf.disassemble(bpf.assemble(prog)) == prog     # all jumps fit in u8
    assert run(prog, 300, (300,)).action == bpf.RET_ALLOW
    assert run(prog, 300, (1,)).action == ERR | 1
    assert run(prog, 328).action == bpf.RET_ALLOW
    assert run(prog, 7).action == ERR | 38


def test_bst_executes_fewer_instructions():
    pol = _big_policy()
    lin, bst = compile_policy(pol, layout="linear"), compile_policy(pol, layout="bst")
    worst = lambda p: max(run(p, nr).steps for nr in range(0, 460))
    # O(n) vs O(log n): the worst case must shrink by an order of magnitude.
    assert worst(bst) * 10 < worst(lin)

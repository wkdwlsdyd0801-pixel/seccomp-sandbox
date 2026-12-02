"""Milestone 3: exec pinning + escape-attempt suite.

Emulator tests run anywhere; the kernel tests run every case in
targets/escape_suite.c natively and under policies/jail.json.
"""

import platform
import subprocess
import sys
from pathlib import Path

import pytest

from seccomplab import bpf
from seccomplab.compiler import PIN_HI, PIN_LO, PIN_VALUE, compile_policy, load_policy, resolve
from seccomplab.emulate import run

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
POLICIES = ROOT / "policies"
EXECVE, CLONE = 59, 56
CLONE_THREAD, CLONE_NEWUSER, SIGCHLD = 0x10000, 0x10000000, 17
GLIBC_THREAD_FLAGS = 0x3D0F00  # VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|*_TID


# --- compiler / emulator ----------------------------------------------------

def test_exec_pin_matches_only_the_sentinel_pointer():
    prog = compile_policy(load_policy(POLICIES / "jail.json"))
    assert run(prog, EXECVE, (PIN_VALUE,)).action == bpf.RET_ALLOW
    # Any other pointer -> default KILL, not errno: a wrong guess must cost
    # the attacker the process, otherwise the address could be brute-forced.
    assert run(prog, EXECVE, (0x7FFF_0000_1000,)).action == bpf.RET_KILL_PROCESS
    assert run(prog, EXECVE, (PIN_LO,)).action == bpf.RET_KILL_PROCESS  # high half differs


def test_jail_allows_threads_but_not_processes():
    prog = compile_policy(load_policy(POLICIES / "jail.json"))
    assert run(prog, CLONE, (GLIBC_THREAD_FLAGS,)).action == bpf.RET_ALLOW
    assert run(prog, CLONE, (0x01200011,)).action == bpf.RET_ERRNO | 1          # glibc fork()
    assert run(prog, CLONE, (CLONE_THREAD | CLONE_NEWUSER,)).action == bpf.RET_ERRNO | 1


def test_sentinel_appears_once_per_half():
    words = [i.k for i in compile_policy(load_policy(POLICIES / "jail.json")) if i.code == bpf.JEQ_K]
    assert words.count(PIN_LO) == 1 and words.count(PIN_HI) == 1


@pytest.mark.parametrize("bad", [
    {"syscall": "execve", "args": [{"index": 0, "op": "ne", "value": "$EXEC_PATH"}]},
    {"syscall": "execve", "args": [{"index": 0, "value": "$EXEC_PATH", "width": 32}]},
    {"syscall": "socket", "args": [{"index": 0, "value": PIN_LO}]},              # literal collision
    {"syscall": "socket", "args": [{"index": 0, "value": PIN_HI << 32}]},
])
def test_exec_pin_misuse_rejected(bad):
    with pytest.raises(ValueError):
        resolve({"rules": [bad]})


# --- in-kernel --------------------------------------------------------------

kernel = pytest.mark.skipif(
    platform.machine() != "x86_64" or not (BUILD / "escape_suite").exists(),
    reason="needs x86_64 Linux and `make -f build.mk all`",
)


@kernel
def test_loader_rejects_unpaired_pin_word(tmp_path):
    f = tmp_path / "half.bpf"
    f.write_bytes(bpf.assemble([bpf.jeq(PIN_LO), bpf.ret(bpf.RET_ALLOW)]))
    r = subprocess.run([BUILD / "sbx_run", f, BUILD / "hello"], capture_output=True, text=True)
    assert r.returncode == 2 and "exec-pin" in r.stderr


@kernel
def test_jail_blocks_every_applicable_escape():
    sys.path.insert(0, str(ROOT / "scripts"))
    import escape_suite as es

    rows = {r["case"]: r for r in es.matrix()}
    assert rows["thread"]["jail"] == "OK"
    applicable = [c for c, r in rows.items() if c not in es.BENIGN and r["native"] == "ESCAPED"]
    # Guard against a vacuous pass: most techniques must work natively here.
    assert len(applicable) >= 8, rows
    leaks = {c: rows[c]["jail"] for c in applicable if not es.blocked(rows[c]["jail"])}
    assert not leaks, leaks
    # The weaker presets have known holes the suite must detect.
    assert rows["reexec"]["minimal"] == "ESCAPED"
    assert rows["fork_bomb"]["container_like"] == "ESCAPED"

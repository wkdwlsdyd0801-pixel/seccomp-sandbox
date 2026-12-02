"""Milestone 5: overhead benchmark helpers and Docker-profile conversion.

The profile below is a tiny hand-written sample in Docker's JSON *format*
(not the real Docker profile); it exercises every conversion rule.
"""

import json
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from seccomplab import bpf
from seccomplab.compiler import compile_policy, resolve
from seccomplab.dockerconv import UNISTD, convert, host_syscall_table
from seccomplab.emulate import run

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
sys.path.insert(0, str(ROOT / "scripts"))

TABLE = {"read": 0, "write": 1, "mmap": 9, "clone": 56, "execve": 59, "personality": 135,
         "unshare": 272, "socket": 41, "kcmp": 312, "clone3": 435}
NS = 0x7E020000  # CLONE_NEW* flags, as in Docker's clone rule

SAMPLE = {
    "defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1,
    "syscalls": [
        {"names": ["read", "write", "mmap", "execve", "not_on_this_host"], "action": "SCMP_ACT_ALLOW"},
        {"names": ["personality"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}]},
        {"names": ["clone"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 0, "value": NS, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
         "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
        {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38,
         "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
        {"names": ["unshare"], "action": "SCMP_ACT_ALLOW", "includes": {"caps": ["CAP_SYS_ADMIN"]}},
        {"names": ["socket"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["s390x"]}},
        {"names": ["kcmp"], "action": "SCMP_ACT_ALLOW",
         "args": [{"index": 0, "value": 5, "op": "SCMP_CMP_GT"}]},
    ],
}


def _prog():
    pol, report = convert(SAMPLE, TABLE)
    return compile_policy(resolve(pol)), report


def test_conversion_follows_docker_semantics():
    prog, report = _prog()
    act = lambda nr, *a: run(prog, nr, a).action  # noqa: E731
    assert act(0) == bpf.RET_ALLOW                              # plain allow
    assert act(135, 0) == bpf.RET_ALLOW                          # personality(0)
    assert act(135, 8) == bpf.RET_ERRNO | 1                      # other persona -> default EPERM
    assert act(56, 0x3D0F00) == bpf.RET_ALLOW                    # thread clone
    assert act(56, 0x10000000) == bpf.RET_ERRNO | 1              # CLONE_NEWUSER masked out
    assert act(435) == bpf.RET_ERRNO | 38                        # clone3 -> ENOSYS
    assert act(272) == bpf.RET_ERRNO | 1                         # needs CAP_SYS_ADMIN
    assert act(41) == bpf.RET_ERRNO | 1                          # other arch only
    assert report["unknown_names"] == ["not_on_this_host"]


def test_unsupported_ops_fail_closed():
    prog, report = _prog()
    # kcmp's GT rule cannot be expressed -> skipped -> denied, never allowed.
    assert report["skipped_op"] == 1
    assert run(prog, 312, (9,)).action == bpf.RET_ERRNO | 1


def test_errno_rules_take_priority_over_allow():
    # libseccomp: ERRNO beats ALLOW when both match; our compiler is first-match.
    prof = {"syscalls": [
        {"names": ["read"], "action": "SCMP_ACT_ALLOW"},
        {"names": ["read"], "action": "SCMP_ACT_ERRNO", "errnoRet": 13}]}
    pol, _ = convert(prof, TABLE)
    assert run(compile_policy(resolve(pol)), 0).action == bpf.RET_ERRNO | 13


@pytest.mark.skipif(not UNISTD.exists(), reason="needs linux-libc-dev headers")
def test_host_table_matches_known_numbers():
    t = host_syscall_table()
    assert (t["read"], t["execve"], t["getppid"], t["io_uring_setup"]) == (0, 59, 110, 425)


def test_bench_policy_sizes_and_bst_bound():
    import bench_overhead as bo
    base = {"default": "kill", "layout": "linear", "syscalls": {0: [("allow", [])], 1: [("allow", [])]}}
    lin = compile_policy(bo.sized_policy(base, 400, "linear"))
    bst = compile_policy(bo.sized_policy(base, 400, "bst"))
    # Worst case (highest number) walks the whole chain linearly, log(n) in the BST.
    assert run(lin, bo.UNASSIGNED).steps > 400 > 20 > run(bst, bo.UNASSIGNED).steps
    assert run(lin, bo.UNASSIGNED).action == run(bst, bo.UNASSIGNED).action == bpf.RET_ERRNO | 38
    assert run(bst, bo.GETPPID, (1,)).action == bpf.RET_KILL_PROCESS   # arg check holds


kernel = pytest.mark.skipif(
    platform.system() != "Linux" or platform.machine() != "x86_64" or not (BUILD / "bench_syscall").exists(),
    reason="needs x86_64 Linux and `make -f build.mk all`")


@kernel
def test_bench_binary_runs_under_its_own_filter(tmp_path):
    import bench_overhead as bo
    pol = bo.sized_policy(bo.base_policy(), 64, "bst")
    filt = tmp_path / "b.bpf"
    filt.write_bytes(bpf.assemble(compile_policy(pol)))
    for nr in (bo.GETPID, bo.GETPPID, bo.UNASSIGNED):
        out = subprocess.run([BUILD / "sbx_run", filt, BUILD / "bench_syscall", str(nr), "1000", "0"],
                             capture_output=True, text=True, timeout=30)
        assert out.returncode == 0 and out.stdout.startswith("ns_per_call=")


@kernel
def test_converted_profile_runs_hello(tmp_path):
    gen = json.loads((ROOT / "results" / "generated" / "hello.json").read_text())
    names = gen["allow"] + ["execve", "mprotect"]
    prof = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": names, "action": "SCMP_ACT_ALLOW"}]}
    pol, _ = convert(prof, host_syscall_table())
    filt = tmp_path / "d.bpf"
    filt.write_bytes(bpf.assemble(compile_policy(resolve(pol))))
    out = subprocess.run([BUILD / "sbx_run", filt, BUILD / "hello"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and "hello" in out.stdout

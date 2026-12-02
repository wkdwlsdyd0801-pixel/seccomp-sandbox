"""End-to-end: load real filters into the kernel via build/sbx_run.

Skipped automatically when the binaries are not built or the host is not
x86_64 Linux (the compiler targets AUDIT_ARCH_X86_64 only for now).
"""

import platform
import signal
import subprocess
from pathlib import Path

import pytest

BUILD = Path(__file__).resolve().parent.parent / "build"
pytestmark = pytest.mark.skipif(
    platform.machine() != "x86_64" or not (BUILD / "sbx_run").exists(),
    reason="needs x86_64 Linux and `make -f build.mk all`",
)


def run(policy, target):
    return subprocess.run(
        [BUILD / "sbx_run", BUILD / f"{policy}.bpf", BUILD / target],
        capture_output=True, text=True, timeout=10,
    )


def test_benign_target_runs():
    r = run("minimal", "hello")
    assert r.returncode == 0
    assert "hello from inside the sandbox" in r.stdout


def test_socket_escape_is_killed_with_sigsys():
    r = run("minimal", "escape_socket")
    # Popen reports death-by-signal as a negative return code.
    assert r.returncode == -signal.SIGSYS
    assert "FAILED" not in r.stdout


def test_socket_argument_filter_in_kernel():
    r = run("net_unix", "socket_families")
    assert r.returncode == 0
    # AF_UNIX allowed; AF_INET denied with errno (process survives), and the
    # dirty-upper-half trick does not get AF_INET past the 32-bit compare.
    assert r.stdout.split() == ["unix=ok", "inet=EAFNOSUPPORT", "inet_dirty_hi=EAFNOSUPPORT"]


def test_wx_guard_blocks_executable_memory():
    r = run("wx_guard", "wx_escape_static")
    assert r.returncode == 0
    assert r.stdout.split() == ["mmap_rwx=EACCES", "mmap_rw=ALLOWED", "mprotect_rx=EACCES"]


@pytest.mark.parametrize("layout", ["linear", "bst"])
def test_long_allowlist_layouts_in_kernel(tmp_path, layout):
    # ~300-entry allowlist: exercises long-jump trampolines in a real kernel.
    from seccomplab import bpf
    from seccomplab.compiler import compile_policy, resolve

    filler = [n for n in range(60, 400) if n not in (41, 101)]  # still no socket/ptrace
    pol = resolve({"extends": "minimal", "allow": filler}, BUILD.parent / "policies")
    f = tmp_path / f"big_{layout}.bpf"
    f.write_bytes(bpf.assemble(compile_policy(pol, layout=layout)))
    ok = subprocess.run([BUILD / "sbx_run", f, BUILD / "hello"], capture_output=True, text=True, timeout=10)
    bad = subprocess.run([BUILD / "sbx_run", f, BUILD / "escape_socket"], capture_output=True, text=True, timeout=10)
    assert ok.returncode == 0 and "hello" in ok.stdout
    assert bad.returncode == -signal.SIGSYS

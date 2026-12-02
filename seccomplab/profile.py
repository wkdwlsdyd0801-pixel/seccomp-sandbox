"""Profile a workload's syscalls and generate a minimal seccomp policy.

    python -m seccomplab.profile -o gen.json -- build/hello
    python -m seccomplab.profile --compare minimal,jail -- build/escape_suite thread

Pipeline:
    build/sbx_trace (ptrace)  ->  Profile (syscall counts + watched args)
        -> generate()  ->  policy JSON that seccomplab.compiler understands
        -> validate()  ->  run the workload under the generated filter in the
                           kernel and check it behaves exactly as natively.

WHY generate instead of hand-writing: hand-written allowlists drift toward
"whatever made it stop crashing" and tend to over-permit.  A profile states
what the workload *did*, and overpermission() turns the difference into a
number we can track.  The catch is coverage: code paths the profiling run
never hit (error handling, rare features) will be killed later, so the
profiling workload must be representative and validate() must pass.
"""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import bpf
from .compiler import CONSTANTS, EXEC_PATH, compile_policy, parse_action, resolve
from .syscalls import X86_64

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
NAMES = {nr: name for name, nr in X86_64.items()}

SOCKET, CLONE, CLONE3, EXECVE, MMAP, MPROTECT, FORK, VFORK = 41, 56, 435, 59, 9, 10, 57, 58
PROT_EXEC = CONSTANTS["PROT_EXEC"]
NS_FLAGS = ("CLONE_NEWNS|CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET|"
            "CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWCGROUP")


@dataclass
class Profile:
    counts: dict[int, int] = field(default_factory=dict)      # nr -> times entered
    args: dict[tuple[int, int], set] = field(default_factory=dict)  # (nr, idx) -> values
    foreign_arch: int = 0   # non-zero if the workload used a compat ABI
    exit: int = 0

    @property
    def syscalls(self) -> set[int]:
        return set(self.counts)


def parse_trace(text: str) -> Profile:
    """Parse the line format written by sandbox/sbx_trace.c."""
    p = Profile()
    for line in text.splitlines():
        kind, *f = line.split()
        if kind == "nr":
            p.counts[int(f[0])] = int(f[1])
        elif kind == "arg":
            p.args.setdefault((int(f[0]), int(f[1])), set()).add(int(f[2], 16))
        elif kind == "arch":
            p.foreign_arch = int(f[0], 16)
        elif kind == "exit":
            p.exit = int(f[0])
        else:
            raise ValueError(f"unexpected trace line: {line!r}")
    return p


def trace(cmd: list[str], tracer: Path = BUILD / "sbx_trace", timeout: int = 60) -> Profile:
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "trace.txt"
        # WHY capture (pipes) instead of /dev/null: libc probes its stdio
        # (isatty -> ioctl(TCGETS) only when stdout is a character device), so
        # the profile depends on where output goes.  Pipes match how
        # validate() and scripts run the workload under the filter.
        subprocess.run([str(tracer), str(out), *cmd], capture_output=True,
                       stdin=subprocess.DEVNULL, timeout=timeout)
        return parse_trace(out.read_text())


def _name(nr: int):
    # Unknown numbers stay raw ints: the compiler accepts them, and a wrong
    # name would be worse than an unreadable one.
    return NAMES.get(nr, nr)


def generate(p: Profile, name: str = "generated", description: str = "") -> dict:
    """Turn a profile into the tightest policy that still lets the workload run.

    Plain syscalls become an allowlist.  Syscalls whose *arguments* matter for
    escapes get argument rules derived from what was observed:
      execve  pinned to the loader's own exec if the workload never re-execs
      socket  only the address families that were used
      clone   never new namespaces; threads-only if the workload never forked
      clone3  ENOSYS (its flags live behind a pointer BPF cannot read), which
              makes glibc fall back to clone() -- where the flags ARE checked
      mmap/mprotect  W^X if the workload never asked for executable memory
    """
    rules, allow = [], []
    seen = p.syscalls
    for nr in sorted(seen - {SOCKET, CLONE, CLONE3, EXECVE, MMAP, MPROTECT}):
        allow.append(_name(nr))

    # One execve = only the loader's exec of the workload itself.
    if p.counts.get(EXECVE, 0) <= 1:
        rules.append({"syscall": "execve", "action": "allow",
                      "args": [{"index": 0, "op": "eq", "value": EXEC_PATH}]})
    else:
        allow.append("execve")

    if SOCKET in seen:
        for dom in sorted(p.args.get((SOCKET, 0), ())):
            # width 32: the kernel ignores the upper half of an int argument,
            # so a 64-bit compare could be dodged with garbage high bits.
            rules.append({"syscall": "socket", "action": "allow",
                          "args": [{"index": 0, "op": "eq", "value": dom & 0xFFFFFFFF, "width": 32}]})
        rules.append({"syscall": "socket", "action": "errno:EAFNOSUPPORT"})

    if CLONE in seen or CLONE3 in seen:
        flags = p.args.get((CLONE, 0), set())
        forked = any(not f & CONSTANTS["CLONE_THREAD"] for f in flags) or \
            FORK in seen or VFORK in seen or p.counts.get(EXECVE, 0) > 1
        if forked:
            cond = {"index": 0, "op": "masked_eq", "value": 0, "mask": NS_FLAGS}
        else:
            cond = {"index": 0, "op": "masked_eq", "value": "CLONE_THREAD",
                    "mask": "CLONE_THREAD|" + NS_FLAGS}
        rules.append({"syscall": "clone", "action": "allow", "args": [cond]})
        rules.append({"syscall": "clone", "action": "errno:EPERM"})
        if CLONE3 in seen:
            rules.append({"syscall": "clone3", "action": "errno:ENOSYS"})

    for nr, sc in ((MMAP, "mmap"), (MPROTECT, "mprotect")):
        if nr not in seen:
            continue
        if any(v & PROT_EXEC for v in p.args.get((nr, 2), ())):
            allow.append(sc)  # dynamic loader maps code: W^X not possible
        else:
            rules.append({"syscall": sc, "action": "allow",
                          "args": [{"index": 2, "op": "masked_eq", "mask": "PROT_EXEC", "value": 0}]})
            rules.append({"syscall": sc, "action": "errno:EACCES"})

    # BST pays off once the chain is long (see README results).
    layout = "bst" if len(allow) + len({r["syscall"] for r in rules}) > 32 else "linear"
    return {"name": name, "description": description or "Generated by seccomplab.profile.",
            "default": "kill", "layout": layout, "allow": allow, "rules": rules}


def allowed_syscalls(resolved: dict) -> set[int]:
    """Syscalls a resolved policy lets through for at least some arguments."""
    ok = (bpf.RET_ALLOW, bpf.RET_LOG)
    return {nr for nr, rules in resolved["syscalls"].items()
            if any(parse_action(a) in ok for a, _ in rules)}


def overpermission(resolved: dict, p: Profile) -> dict:
    """Compare a policy with a profile: what is allowed but unused, and what
    the workload needs but would be denied."""
    allowed, used = allowed_syscalls(resolved), p.syscalls
    return {"allowed": len(allowed), "used": len(used & allowed),
            "unused": sorted(allowed - used), "missing": sorted(used - allowed)}


def resolve_cmd(cmd: list[str]) -> list[str]:
    # sbx_run calls execve (not execvp) so the pinned pointer is exact:
    # it needs a real path, not a bare command name.
    exe = cmd[0] if "/" in cmd[0] else shutil.which(cmd[0])
    if not exe:
        raise FileNotFoundError(cmd[0])
    return [str(Path(exe).resolve()), *cmd[1:]]


def run_under(policy: dict, cmd: list[str], base_dir: Path | None = None, timeout: int = 60):
    """Compile `policy`, run `cmd` under sbx_run, return CompletedProcess."""
    prog = compile_policy(resolve(policy, base_dir) if "syscalls" not in policy else policy)
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "p.bpf"
        f.write_bytes(bpf.assemble(prog))
        return subprocess.run([str(BUILD / "sbx_run"), str(f), *resolve_cmd(cmd)],
                              capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              timeout=timeout)


def validate(policy: dict, cmd: list[str], base_dir: Path | None = None) -> bool:
    """True if the workload behaves identically natively and under `policy`."""
    native = subprocess.run(resolve_cmd(cmd), capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=60)
    boxed = run_under(policy, cmd, base_dir)
    return (boxed.returncode, boxed.stdout) == (native.returncode, native.stdout)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Profile a command and emit a minimal seccomp policy.")
    ap.add_argument("-o", "--output", type=Path, help="write the policy JSON here")
    ap.add_argument("--name", default="generated")
    ap.add_argument("--compare", default="", help="comma-separated policies/ names to compare against")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        ap.error("missing command")
    prof = trace(cmd)
    if prof.foreign_arch:
        print(f"warning: workload used a non-x86_64 ABI ({prof.foreign_arch:#x}); "
              "every policy here kills those calls", file=sys.stderr)
    pol = generate(prof, a.name, "Generated by seccomplab.profile from: " + " ".join(cmd))
    text = json.dumps(pol, indent=2) + "\n"
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(text)
    else:
        print(text)
    ok = validate(pol, cmd)
    print(f"{len(prof.syscalls)} distinct syscalls observed; validation "
          f"{'PASSED' if ok else 'FAILED'} (same exit code and stdout under the filter)",
          file=sys.stderr)
    for name in filter(None, a.compare.split(",")):
        r = overpermission(resolve(json.loads((ROOT / "policies" / f"{name}.json").read_text()),
                                   ROOT / "policies"), prof)
        print(f"{name}: allows {r['allowed']}, unused {len(r['unused'])} "
              f"{[_name(n) for n in r['unused']]}, missing {[_name(n) for n in r['missing']]}",
              file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Compare seccomplab policies with Docker's default seccomp profile.

    make -f build.mk docker-compare     # downloads the pinned profile, then:
    python scripts/docker_compare.py --profile build/docker-default.json \
        --csv results/docker_coverage.csv

The Docker profile is converted (seccomplab.dockerconv), compiled with our
compiler, loaded by our loader and run against the same escape suite, so the
only variable is the policy.  Reported per policy: syscalls it names, how many
are allowed unconditionally, escapes blocked, and whether threads still work.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import escape_suite  # noqa: E402
from seccomplab import bpf  # noqa: E402
from seccomplab.compiler import compile_policy, load_policy, resolve  # noqa: E402
from seccomplab.dockerconv import convert, host_syscall_table  # noqa: E402

BUILD = ROOT / "build"
OURS = ["minimal", "container_like", "jail"]


def surface(resolved: dict) -> tuple[int, int]:
    """(syscalls named, syscalls allowed with no argument check)."""
    syscalls = resolved["syscalls"]
    uncond = sum(1 for rs in syscalls.values() if any(a == "allow" and not c for a, c in rs))
    return len(syscalls), uncond


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", type=Path, required=True, help="Docker/moby default.json")
    ap.add_argument("--csv", type=Path)
    a = ap.parse_args(argv)
    if not escape_suite.TARGET.exists():
        print("build first: make -f build.mk all", file=sys.stderr)
        return 2

    policy, report = convert(json.loads(a.profile.read_text(encoding="utf-8")), host_syscall_table())
    (BUILD / "docker_default.bpf").write_bytes(bpf.assemble(compile_policy(policy)))
    print(f"converted {report['entries']} applicable entries; skipped {report['skipped_op']} "
          f"(unsupported arg op), {report['skipped_action']} (action); "
          f"{len(report['unknown_names'])} names not in this host's header", file=sys.stderr)

    # Same runner, same cases: the Docker profile is just one more column.
    escape_suite.POLICIES = OURS + ["docker_default"]
    rows = escape_suite.matrix()
    rates = escape_suite.rates(rows)
    resolved = {p: load_policy(ROOT / "policies" / f"{p}.json") for p in OURS}
    resolved["docker_default"] = resolve(policy)

    out = []
    for pol in escape_suite.POLICIES:
        named, uncond = surface(resolved[pol])
        b, n, ok = rates[pol]
        holes = [r["case"] for r in rows if r["case"] not in escape_suite.BENIGN
                 and r[pol] == "ESCAPED"]
        out.append({"policy": pol, "syscalls_named": named, "unconditional_allow": uncond,
                    "escapes_blocked": f"{b}/{n}", "threads_ok": ok, "holes": " ".join(holes) or "-"})
    if a.csv:
        a.csv.parent.mkdir(parents=True, exist_ok=True)
        with a.csv.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(out[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(out)
    print("| " + " | ".join(out[0]) + " |")
    print("|" + " --- |" * len(out[0]))
    for r in out:
        print("| " + " | ".join(str(v) for v in r.values()) + " |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

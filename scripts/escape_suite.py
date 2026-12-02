"""Run every escape case natively and under each policy; emit the block-rate table.

    python scripts/escape_suite.py            # prints a Markdown table
    python scripts/escape_suite.py --csv results/escape_matrix.csv

Needs `make -f build.mk all` on x86_64 Linux.  Outcomes per cell:
  ESCAPED            the technique worked -> sandbox failure
  KILLED             seccomp killed the process (SIGSYS)
  DENIED:<ERRNO>     the syscall failed (seccomp errno action)
  OK                 benign case still works
  n/a                case does not escape even natively on this host, so it
                     says nothing about the filter (excluded from the rate)
"""

import argparse
import csv
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
TARGET = BUILD / "escape_suite"
POLICIES = ["minimal", "container_like", "jail"]
BENIGN = {"thread"}  # must keep working; everything else is an attack


def cases() -> list[str]:
    return subprocess.run([TARGET, "--list"], capture_output=True, text=True, check=True).stdout.split()


def classify(proc: subprocess.CompletedProcess, case: str) -> str:
    if proc.returncode == -signal.SIGSYS:
        return "KILLED"
    for line in proc.stdout.splitlines():
        key, _, val = line.partition("=")
        if key == case:
            return val
    # WHY: any other crash is reported, never silently counted as "blocked".
    return f"ERROR(rc={proc.returncode})"


def run_case(case: str, policy: str | None) -> str:
    cmd = [str(TARGET), case]
    if policy:
        cmd = [str(BUILD / "sbx_run"), str(BUILD / f"{policy}.bpf")] + cmd
    return classify(subprocess.run(cmd, capture_output=True, text=True, timeout=20), case)


def matrix() -> list[dict]:
    rows = []
    for case in cases():
        row = {"case": case, "native": run_case(case, None)}
        for pol in POLICIES:
            row[pol] = run_case(case, pol)
        # A technique the host already blocks proves nothing about seccomp.
        if case not in BENIGN and row["native"] != "ESCAPED":
            for pol in POLICIES:
                row[pol] = f"n/a ({row[pol]})"
        rows.append(row)
    return rows


def blocked(cell: str) -> bool:
    return cell == "KILLED" or cell.startswith("DENIED")


def rates(rows: list[dict]) -> dict:
    attacks = [r for r in rows if r["case"] not in BENIGN and r["native"] == "ESCAPED"]
    out = {}
    for pol in POLICIES:
        n_blocked = sum(blocked(r[pol]) for r in attacks)
        benign_ok = all(r[pol] == "OK" for r in rows if r["case"] in BENIGN)
        out[pol] = (n_blocked, len(attacks), benign_ok)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--csv", type=Path)
    args = ap.parse_args(argv)
    if not TARGET.exists():
        print("build first: make -f build.mk all", file=sys.stderr)
        return 2
    rows = matrix()
    cols = ["case", "native"] + POLICIES
    if args.csv:
        args.csv.parent.mkdir(parents=True, exist_ok=True)
        with args.csv.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
    print("| " + " | ".join(cols) + " |")
    print("|" + " --- |" * len(cols))
    for r in rows:
        print("| " + " | ".join(r[c] for c in cols) + " |")
    print()
    for pol, (b, n, ok) in rates(rows).items():
        print(f"{pol}: blocked {b}/{n} escapes, benign thread case {'OK' if ok else 'BROKEN'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

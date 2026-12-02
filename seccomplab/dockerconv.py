"""Convert a Docker/moby seccomp profile (JSON) into a seccomplab policy.

Why: to compare our policies with the profile most containers actually run
under, we compile Docker's profile with the *same* compiler and load it with
the *same* loader, then throw the same escape suite at it.

The conversion models an unprivileged `docker run` on amd64:
  * an entry applies if its `includes` are satisfied and its `excludes` are
    not, given Docker's default capability set (no CAP_SYS_ADMIN etc.);
  * SCMP_CMP_EQ / NE / MASKED_EQ map to eq / ne / masked_eq (all 64-bit, as
    libseccomp compares them); other ops are *skipped*, which can only make
    the converted policy stricter, never looser (fail closed) -- skipped
    entries are reported so the comparison stays honest;
  * syscall names are resolved with the host's <asm/unistd_64.h>, because
    Docker allows far more syscalls than seccomplab's small name table.
"""

import re
from pathlib import Path

# Capabilities Docker grants by default (moby oci/caps/defaults.go).
DOCKER_DEFAULT_CAPS = {
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD",
    "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP",
    "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}
AMD64_NAMES = {"amd64", "x86_64", "SCMP_ARCH_X86_64"}
OPS = {"SCMP_CMP_EQ": "eq", "SCMP_CMP_NE": "ne", "SCMP_CMP_MASKED_EQ": "masked_eq"}
UNISTD = Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h")


def host_syscall_table(header: Path = UNISTD) -> dict[str, int]:
    """name -> number from the kernel UAPI header (x86_64 only)."""
    text = header.read_text(encoding="utf-8")
    return {m[1]: int(m[2]) for m in re.finditer(r"#define __NR_(\w+)\s+(\d+)", text)}


def _applies(entry: dict, caps: set[str]) -> bool:
    inc, exc = entry.get("includes") or {}, entry.get("excludes") or {}
    if inc.get("caps") and not set(inc["caps"]) <= caps:
        return False
    if inc.get("arches") and not AMD64_NAMES & set(inc["arches"]):
        return False
    # WHY "any": an exclude list means "not for containers holding any of these".
    if exc.get("caps") and set(exc["caps"]) & caps:
        return False
    if exc.get("arches") and AMD64_NAMES & set(exc["arches"]):
        return False
    return True


def _action(entry_action: str, errno_ret) -> str | None:
    if entry_action == "SCMP_ACT_ALLOW":
        return "allow"
    if entry_action == "SCMP_ACT_ERRNO":
        return f"errno:{errno_ret or 1}"  # Docker's implicit errno is EPERM
    return None  # TRACE/LOG/KILL variants: not used for amd64 defaults


def _cond(arg: dict) -> dict | None:
    op = OPS.get(arg.get("op"))
    if op is None:
        return None
    if op == "masked_eq":
        # libseccomp: (arg & value) == valueTwo
        return {"index": arg["index"], "op": op, "mask": arg["value"], "value": arg.get("valueTwo", 0)}
    return {"index": arg["index"], "op": op, "value": arg["value"]}


def convert(profile: dict, table: dict[str, int], caps: set[str] = DOCKER_DEFAULT_CAPS) -> tuple[dict, dict]:
    """Return (seccomplab policy dict, report)."""
    report = {"entries": 0, "skipped_op": 0, "skipped_action": 0, "unknown_names": set()}
    rules: dict[int, list] = {}
    for entry in profile.get("syscalls", []):
        if not _applies(entry, caps):
            continue
        report["entries"] += 1
        action = _action(entry.get("action", ""), entry.get("errnoRet"))
        if action is None:
            report["skipped_action"] += 1
            continue
        conds = [_cond(a) for a in entry.get("args") or []]
        if any(c is None for c in conds):
            report["skipped_op"] += 1
            continue
        for name in entry.get("names", []):
            if name not in table:
                # Names for other arches (e.g. i386-only socketcall) or newer
                # kernels than this header; they cannot be reached on amd64 here.
                report["unknown_names"].add(name)
                continue
            rules.setdefault(table[name], []).append((action, conds))

    out = []
    for nr in sorted(rules):
        # WHY non-allow first: libseccomp resolves overlapping rules by action
        # priority (ERRNO beats ALLOW), while our compiler is first-match.
        for action, conds in sorted(rules[nr], key=lambda r: r[0] == "allow"):
            out.append({"syscall": nr, "action": action, "args": conds})
    default = _action(profile.get("defaultAction", "SCMP_ACT_ERRNO"), profile.get("defaultErrnoRet")) or "kill"
    report["unknown_names"] = sorted(report["unknown_names"])
    report["syscalls"] = len(rules)
    report["unconditional_allow"] = sum(
        1 for rs in rules.values() if any(a == "allow" and not c for a, c in rs))
    return {"name": "docker_default", "default": default, "layout": "bst", "rules": out}, report

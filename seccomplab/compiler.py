"""Policy -> seccomp-bpf compiler.

Policy JSON (all keys optional except at least one allow/rule):

    {
      "extends": ["minimal"],          # presets: other policies in the same dir
      "default": "kill",               # action for anything not matched
      "allow":   ["read", "write"],    # unconditional allow (name or number)
      "rules": [                       # per-syscall rules, first match wins
        {"syscall": "socket", "action": "allow",
         "args": [{"index": 0, "op": "eq", "value": "AF_UNIX", "width": 32}]},
        {"syscall": "socket", "action": "errno:EAFNOSUPPORT"}
      ],
      "remove":  ["execve"],           # drop syscalls inherited from a preset
      "layout":  "bst"                 # "linear" (default) or "bst"
    }

Generated layout (every syscall walks it top to bottom):

    A = arch; if A != X86_64 -> KILL   ; WHY: same number = different syscall on
                                       ;      i386; blocks `int 0x80` bypasses.
    A = nr;   if A >= X32_BIT -> KILL  ; WHY: x32 shares AUDIT_ARCH_X86_64.
    dispatch on nr (linear JEQ chain or binary search tree of JGE)
      -> shared RET for unconditional actions
      -> per-syscall block that checks arguments, rule by rule
    otherwise RET default

Usage:  python -m seccomplab.compiler policies/net_unix.json -o build/net_unix.bpf
"""

import argparse
import json
import sys
from pathlib import Path

from . import bpf
from .syscalls import number

# --- actions ----------------------------------------------------------------
ERRNO = {"EPERM": 1, "ENOENT": 2, "EACCES": 13, "EINVAL": 22, "ENOSYS": 38,
         "EAFNOSUPPORT": 97}
BASE_ACTIONS = {
    "allow": bpf.RET_ALLOW,
    "kill": bpf.RET_KILL_PROCESS,      # whole process, not just the thread:
    "kill_thread": bpf.RET_KILL_THREAD,  # a half-dead process is a bad state
    "trap": bpf.RET_TRAP,
    "log": bpf.RET_LOG,                # allow + audit log, used for profiling
}
MAX_ERRNO = 4095  # the kernel clamps larger SECCOMP_RET_DATA values


def parse_action(spec: str) -> int:
    """'allow' | 'kill' | ... | 'errno' | 'errno:13' | 'errno:EACCES'."""
    if spec in BASE_ACTIONS:
        return BASE_ACTIONS[spec]
    if spec == "errno":
        return bpf.RET_ERRNO | ERRNO["EPERM"]
    if spec.startswith("errno:"):
        val = spec[6:]
        n = ERRNO[val] if val in ERRNO else int(val, 0)
        # WHY: errno 0 would make a *denied* syscall look successful to the
        # caller (returns 0) -- almost always a policy typo, so refuse it.
        if not 1 <= n <= MAX_ERRNO:
            raise ValueError(f"errno out of range 1..{MAX_ERRNO}: {spec}")
        return bpf.RET_ERRNO | n
    raise ValueError(f"unknown action '{spec}'")


# --- argument constants -----------------------------------------------------
# Symbolic names make policies reviewable ("AF_UNIX" beats "1").
CONSTANTS = {
    "AF_UNIX": 1, "AF_INET": 2, "AF_INET6": 10, "AF_NETLINK": 16, "AF_PACKET": 17,
    "PROT_READ": 1, "PROT_WRITE": 2, "PROT_EXEC": 4,
    "CLONE_NEWNS": 0x00020000, "CLONE_NEWCGROUP": 0x02000000,
    "CLONE_NEWUTS": 0x04000000, "CLONE_NEWIPC": 0x08000000,
    "CLONE_NEWUSER": 0x10000000, "CLONE_NEWPID": 0x20000000,
    "CLONE_NEWNET": 0x40000000, "CLONE_THREAD": 0x00010000,
}
U64 = (1 << 64) - 1

# Exec pinning.  "$EXEC_PATH" in a policy means "the exact pointer the loader
# passes as execve's path".  That address is only known at run time, so the
# compiler emits two sentinel words that sbx_run patches in place right before
# installing the filter.  WHY a pointer and not the path string: seccomp-bpf
# cannot dereference user memory, it only sees register values.  Pinning the
# pointer means the target cannot re-exec anything, because no code in the new
# address space can know (or cheaply guess) that old loader address.
EXEC_PATH = "$EXEC_PATH"
PIN_LO, PIN_HI = 0x5EC0FFE0, 0x5EC0FFE1  # must match sandbox/sbx_run.c
PIN_VALUE = (PIN_HI << 32) | PIN_LO


def parse_value(v) -> int:
    """int, "0x10", "AF_UNIX" or "CLONE_NEWNS|CLONE_NEWUSER"."""
    if isinstance(v, int):
        v &= U64  # negative ints (e.g. AT_FDCWD) -> two's complement
        # WHY: a literal that happens to equal a sentinel word would be
        # silently rewritten by the loader into a pointer.  Refuse it.
        if v & 0xFFFFFFFF in (PIN_LO, PIN_HI) or v >> 32 in (PIN_LO, PIN_HI):
            raise ValueError(f"value {v:#x} collides with the exec-pin sentinel")
        return v
    if v == EXEC_PATH:
        return PIN_VALUE
    out = 0
    for part in str(v).split("|"):
        part = part.strip()
        out |= CONSTANTS[part] if part in CONSTANTS else int(part, 0)
    return parse_value(out)


def syscall_nr(s) -> int:
    # Raw numbers let policies cover syscalls missing from the name table
    # (and let tests build very long allowlists).
    if isinstance(s, int):
        if not 0 <= s < bpf.X32_SYSCALL_BIT:
            raise ValueError(f"syscall number out of range: {s}")
        return s
    return number(s)


def parse_cond(c: dict) -> dict:
    idx = int(c["index"])
    if not 0 <= idx <= 5:
        raise ValueError("argument index must be 0..5")
    op = c.get("op", "eq")
    if op not in ("eq", "ne", "masked_eq"):
        raise ValueError(f"unknown op '{op}'")
    # WHY width: seccomp sees raw 64-bit registers, but for C `int` arguments
    # (socket domain, fd, ...) the kernel ignores the upper 32 bits.  An
    # attacker can set garbage there: socket(0xdead00000002) is AF_INET to
    # the kernel.  For "eq" that just fails closed, but for "ne" it would
    # *pass* the check -- so int arguments must be compared as 32-bit.
    width = int(c.get("width", 64))
    if width not in (32, 64):
        raise ValueError("width must be 32 or 64")
    mask_all = U64 if width == 64 else 0xFFFFFFFF
    if c["value"] == EXEC_PATH and (op != "eq" or width != 64 or "mask" in c):
        # A pointer is only meaningful as a full 64-bit equality check.
        raise ValueError("$EXEC_PATH needs op 'eq', width 64 and no mask")
    value = parse_value(c["value"]) & mask_all
    mask = (parse_value(c["mask"]) if "mask" in c else mask_all) & mask_all
    if op == "masked_eq" and value & ~mask:
        raise ValueError(f"value {value:#x} has bits outside mask {mask:#x}: can never match")
    return {"index": idx, "op": op, "value": value, "mask": mask, "width": width}


# --- policy loading and inheritance ----------------------------------------

def resolve(policy: dict, base_dir: Path | None = None, _seen=()) -> dict:
    """Flatten 'extends' and normalise into {default, layout, syscalls}.

    syscalls maps nr -> ordered list of (action, [conds]).  A child that
    mentions a syscall (allow, rules or remove) *replaces* the parent's
    treatment of it -- overriding is predictable, merging rules is not.
    """
    out = {"default": "kill", "layout": "linear", "syscalls": {}}
    parents = policy.get("extends", [])
    if isinstance(parents, str):
        parents = [parents]
    for name in parents:
        if base_dir is None:
            raise ValueError("'extends' needs the policy directory")
        if name in _seen:
            raise ValueError(f"policy inheritance cycle via '{name}'")
        parent = json.loads((base_dir / f"{name}.json").read_text(encoding="utf-8"))
        p = resolve(parent, base_dir, _seen + (name,))
        out["default"], out["layout"] = p["default"], p["layout"]
        out["syscalls"].update(p["syscalls"])

    out["default"] = policy.get("default", out["default"])
    out["layout"] = policy.get("layout", out["layout"])
    parse_action(out["default"])
    if out["layout"] not in ("linear", "bst"):
        raise ValueError("layout must be 'linear' or 'bst'")

    own: dict[int, list] = {}
    for r in policy.get("rules", []):
        nr = syscall_nr(r["syscall"])
        action = r.get("action", "allow")
        parse_action(action)
        own.setdefault(nr, []).append((action, [parse_cond(c) for c in r.get("args", [])]))
    ruled = set(own)
    for s in policy.get("allow", []):
        nr = syscall_nr(s)
        if nr in ruled:
            # WHY: "allow socket" next to "socket only if AF_UNIX" is
            # ambiguous; make the author pick one instead of guessing.
            raise ValueError(f"syscall {s} is in both 'allow' and 'rules'")
        own[nr] = [("allow", [])]
    out["syscalls"].update(own)
    for s in policy.get("remove", []):
        out["syscalls"].pop(syscall_nr(s), None)

    if not out["syscalls"]:
        raise ValueError("policy allows nothing (need 'allow' or 'rules')")
    return out


def load_policy(path: str | Path) -> dict:
    path = Path(path)
    return resolve(json.loads(path.read_text(encoding="utf-8")), path.parent)


# --- code generation --------------------------------------------------------

LEAF = 3  # BST leaves with <= LEAF syscalls use a short linear JEQ chain


def _emit_cond(c: dict, fail: str, fresh) -> list:
    S, L = bpf.SymInsn, bpf.Label
    halves = [(bpf.arg_lo(c["index"]), c["value"] & 0xFFFFFFFF, c["mask"] & 0xFFFFFFFF)]
    if c["width"] == 64:
        halves.append((bpf.arg_hi(c["index"]), c["value"] >> 32, c["mask"] >> 32))
    out = []
    if c["op"] == "ne":
        # Match if ANY half differs: equal low word -> check high word.
        ok = fresh("ne_ok")
        for i, (off, val, _) in enumerate(halves):
            last = i == len(halves) - 1
            out += [S(bpf.LD_ABS_W, k=off),
                    S(bpf.JEQ_K, k=val, jt=fail if last else None, jf=ok)]
        return out + [L(ok)]
    for off, val, mask in halves:
        if c["op"] == "masked_eq" and mask == 0:
            continue  # (A & 0) == 0 always holds; skip the dead check
        out.append(S(bpf.LD_ABS_W, k=off))
        if c["op"] == "masked_eq" and mask != 0xFFFFFFFF:
            out.append(S(bpf.AND_K, k=mask))
        out.append(S(bpf.JEQ_K, k=val, jf=fail))
    return out


def _dispatch_linear(nrs, target, default):
    S = bpf.SymInsn
    return [S(bpf.JEQ_K, k=nr, jt=target[nr]) for nr in nrs] + [S(bpf.RET_K, k=default)]


def _dispatch_bst(nrs, target, default, fresh):
    # WHY: a linear chain costs O(n) comparisons for a syscall near the end
    # (or any denied one).  Splitting on JGE pivots costs O(log n), which
    # is what Docker/libseccomp do for long allowlists.
    if len(nrs) <= LEAF:
        return _dispatch_linear(nrs, target, default)
    mid = len(nrs) // 2
    right = fresh("bst")
    return ([bpf.SymInsn(bpf.JGE_K, k=nrs[mid], jt=right)]
            + _dispatch_bst(nrs[:mid], target, default, fresh)
            + [bpf.Label(right)]
            + _dispatch_bst(nrs[mid:], target, default, fresh))


def compile_policy(policy: dict, base_dir: Path | None = None, layout: str | None = None) -> list[bpf.Insn]:
    if "syscalls" not in policy:
        policy = resolve(policy, base_dir)
    layout = layout or policy["layout"]
    default = parse_action(policy["default"])
    S, L = bpf.SymInsn, bpf.Label
    counter = [0]

    def fresh(prefix):
        counter[0] += 1
        return f"{prefix}{counter[0]}"

    # Each syscall jumps either to a shared "return X" or to its own block.
    target, blocks, shared = {}, [], {}
    for nr in sorted(policy["syscalls"]):  # sorted -> byte-identical output
        rules = policy["syscalls"][nr]
        if len(rules) == 1 and not rules[0][1]:
            act = parse_action(rules[0][0])
            target[nr] = shared.setdefault(act, f"ret_{act:08x}")
            continue
        target[nr] = f"sys_{nr}"
        blocks.append(L(target[nr]))
        for action, conds in rules:
            nxt = fresh("next")
            for c in conds:
                blocks += _emit_cond(c, nxt, fresh)
            blocks += [S(bpf.RET_K, k=parse_action(action)), L(nxt)]
        # No rule matched: fall back to the policy default (deny).
        blocks.append(S(bpf.RET_K, k=default))

    items = [
        S(bpf.LD_ABS_W, k=bpf.OFF_ARCH),
        S(bpf.JEQ_K, k=bpf.AUDIT_ARCH_X86_64, jf="kill"),
        S(bpf.LD_ABS_W, k=bpf.OFF_NR),
        S(bpf.JGE_K, k=bpf.X32_SYSCALL_BIT, jt="kill"),
    ]
    nrs = sorted(target)
    if layout == "bst":
        items += _dispatch_bst(nrs, target, default, fresh)
    else:
        items += _dispatch_linear(nrs, target, default)
    items += blocks
    for act, label in shared.items():
        items += [L(label), S(bpf.RET_K, k=act)]
    items += [L("kill"), S(bpf.RET_K, k=bpf.RET_KILL_PROCESS)]
    return bpf.link(items)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("policy")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--layout", choices=["linear", "bst"], help="override the policy's layout")
    args = ap.parse_args(argv)
    prog = compile_policy(load_policy(args.policy), layout=args.layout)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(bpf.assemble(prog))
    print(f"{args.policy}: {len(prog)} instructions -> {out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

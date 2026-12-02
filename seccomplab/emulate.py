"""Userspace interpreter for the classic-BPF subset seccomplab emits.

Two uses:
  * tests check filter *logic* on any OS, without loading it into a kernel;
  * it counts executed instructions, which is the cost the kernel pays on
    every syscall -- this is how linear vs. binary-search layouts are compared.
"""

import struct
from dataclasses import dataclass

from . import bpf


@dataclass
class Result:
    action: int
    steps: int  # instructions executed, including the final RET


def seccomp_data(nr: int, args=(), arch: int = bpf.AUDIT_ARCH_X86_64) -> bytes:
    # Same layout as struct seccomp_data: int nr; u32 arch; u64 ip; u64 args[6].
    a = list(args) + [0] * (6 - len(args))
    return struct.pack("<iIQ6Q", nr, arch, 0, *[x & 0xFFFFFFFFFFFFFFFF for x in a])


def run(prog: list[bpf.Insn], nr: int, args=(), arch: int = bpf.AUDIT_ARCH_X86_64) -> Result:
    data = seccomp_data(nr, args, arch)
    pc = acc = steps = 0
    while True:
        if pc >= len(prog):
            # WHY: the kernel verifier guarantees every path ends in RET; if
            # ours did not, this is a compiler bug worth failing loudly on.
            raise AssertionError("fell off the end of the program")
        i = prog[pc]
        steps += 1
        if i.code == bpf.LD_ABS_W:
            (acc,) = struct.unpack_from("<I", data, i.k)
        elif i.code == bpf.AND_K:
            acc &= i.k
        elif i.code == bpf.JEQ_K:
            pc += i.jt if acc == i.k else i.jf
        elif i.code == bpf.JGE_K:
            pc += i.jt if acc >= i.k else i.jf
        elif i.code == bpf.JA:
            pc += i.k
        elif i.code == bpf.RET_K:
            return Result(i.k, steps)
        else:
            raise AssertionError(f"unexpected opcode {i.code:#x}")
        pc += 1

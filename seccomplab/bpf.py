"""Minimal classic-BPF assembler for seccomp filters.

Only the handful of opcodes seccomp actually needs are modelled.  Each
instruction is serialised exactly like the kernel's `struct sock_filter`
(u16 code, u8 jt, u8 jf, u32 k), little-endian, so the C loader can hand
the bytes to the kernel without any parsing.
"""

import struct
from dataclasses import dataclass

# --- opcode building blocks (linux/bpf_common.h) ---------------------------
BPF_LD, BPF_ALU, BPF_JMP, BPF_RET = 0x00, 0x04, 0x05, 0x06
BPF_W, BPF_ABS, BPF_K = 0x00, 0x20, 0x00
BPF_JA, BPF_JEQ, BPF_JGE, BPF_AND = 0x00, 0x10, 0x30, 0x50

LD_ABS_W = BPF_LD | BPF_W | BPF_ABS      # A = *(u32 *)(seccomp_data + k)
JEQ_K = BPF_JMP | BPF_JEQ | BPF_K        # if (A == k) goto jt else jf
JGE_K = BPF_JMP | BPF_JGE | BPF_K        # if (A >= k) goto jt else jf
RET_K = BPF_RET | BPF_K                  # return k (the seccomp action)
AND_K = BPF_ALU | BPF_AND | BPF_K        # A &= k   (used for flag/bit masks)
JA = BPF_JMP | BPF_JA                    # pc += k  (32-bit offset, unconditional)

CONDITIONAL = (JEQ_K, JGE_K)

# --- seccomp return actions (linux/seccomp.h) ------------------------------
# Order matters to the kernel: when several stacked filters disagree, the
# most restrictive action wins (KILL_PROCESS > ... > ALLOW).
RET_KILL_PROCESS = 0x80000000
RET_KILL_THREAD = 0x00000000
RET_TRAP = 0x00030000
RET_ERRNO = 0x00050000
RET_LOG = 0x7FFC0000
RET_ALLOW = 0x7FFF0000

# --- struct seccomp_data offsets ------------------------------------------
OFF_NR = 0      # int nr
OFF_ARCH = 4    # __u32 arch
OFF_ARGS = 16   # __u64 args[6]; classic BPF loads 32 bits at a time, so
                # each argument is read as two words (little-endian: lo, hi)

AUDIT_ARCH_X86_64 = 0xC000003E
X32_SYSCALL_BIT = 0x40000000

MAX_INSNS = 4096  # BPF_MAXINSNS: the kernel rejects longer programs


@dataclass(frozen=True)
class Insn:
    code: int
    jt: int
    jf: int
    k: int

    def pack(self) -> bytes:
        # WHY: jt/jf are u8 -> a conditional jump can only skip 255 insns.
        # The compiler must keep jumps short; assert instead of silently
        # wrapping, because a wrapped offset would jump into the wrong rule.
        if not (0 <= self.jt <= 255 and 0 <= self.jf <= 255):
            raise ValueError(f"jump offset out of range: {self}")
        return struct.pack("<HBBI", self.code, self.jt, self.jf, self.k & 0xFFFFFFFF)


def load(offset: int) -> Insn:
    return Insn(LD_ABS_W, 0, 0, offset)


def jeq(k: int, jt: int = 0, jf: int = 0) -> Insn:
    return Insn(JEQ_K, jt, jf, k)


def jge(k: int, jt: int = 0, jf: int = 0) -> Insn:
    return Insn(JGE_K, jt, jf, k)


def ret(action: int) -> Insn:
    return Insn(RET_K, 0, 0, action)


def and_k(mask: int) -> Insn:
    return Insn(AND_K, 0, 0, mask)


def arg_lo(index: int) -> int:
    return OFF_ARGS + 8 * index


def arg_hi(index: int) -> int:
    return OFF_ARGS + 8 * index + 4


# --- symbolic assembly with automatic long-jump trampolines -----------------
# The compiler emits jumps to *labels* and lets link() turn them into the
# numeric offsets the kernel wants.  This matters because conditional jumps
# only have an 8-bit offset: a JEQ at the top of a 300-syscall allowlist
# cannot reach a block at the bottom.  link() detects such jumps and routes
# them through an adjacent unconditional JA (32-bit offset) instead of
# failing or, worse, silently truncating the offset.


@dataclass(frozen=True)
class Label:
    name: str


@dataclass
class SymInsn:
    code: int
    k: int = 0
    jt: str | None = None   # label name, or None = fall through to next insn
    jf: str | None = None
    target: str | None = None  # JA only: label to jump to


def link(items: list) -> list[Insn]:
    items = list(items)
    fresh = 0
    while True:
        # Pass 1: assign an address to every real instruction and label.
        addr, pc = {}, 0
        for it in items:
            if isinstance(it, Label):
                addr[it.name] = pc
            else:
                pc += 1

        def offset(label, at):
            if label is None:
                return 0
            off = addr[label] - (at + 1)
            # WHY: classic BPF only jumps forward; a backward jump would be a
            # loop and the kernel verifier rejects it.  Catch it at build time.
            if off < 0:
                raise ValueError(f"backward jump to {label}")
            return off

        # Pass 2: find the first conditional jump that does not fit in u8.
        pc, far = 0, None
        for idx, it in enumerate(items):
            if isinstance(it, Label):
                continue
            if it.code in CONDITIONAL:
                for side in ("jt", "jf"):
                    if offset(getattr(it, side), pc) > 255:
                        far = (idx, side)
                        break
            if far:
                break
            pc += 1
        if far is None:
            break

        # Rewrite  Jcond far, near  ->  Jcond T, N ; T: JA far ; N:
        idx, side = far
        insn = items[idx]
        t, n = f".tramp{fresh}", f".next{fresh}"
        fresh += 1
        other = "jf" if side == "jt" else "jt"
        if getattr(insn, other) is None:
            setattr(insn, other, n)  # fall-through now has to hop over the JA
        far_label = getattr(insn, side)
        setattr(insn, side, t)
        items[idx + 1:idx + 1] = [Label(t), SymInsn(JA, target=far_label), Label(n)]

    # Pass 3: emit numeric instructions.
    out, pc = [], 0
    for it in items:
        if isinstance(it, Label):
            continue
        if it.code == JA:
            out.append(Insn(JA, 0, 0, offset(it.target, pc)))
        elif it.code in CONDITIONAL:
            out.append(Insn(it.code, offset(it.jt, pc), offset(it.jf, pc), it.k))
        else:
            out.append(Insn(it.code, 0, 0, it.k))
        pc += 1
    return out


def assemble(program: list[Insn]) -> bytes:
    if not program or len(program) > MAX_INSNS:
        raise ValueError(f"program length {len(program)} not in 1..{MAX_INSNS}")
    return b"".join(i.pack() for i in program)


def disassemble(blob: bytes) -> list[Insn]:
    if len(blob) % 8:
        raise ValueError("BPF blob length must be a multiple of 8")
    return [Insn(*struct.unpack_from("<HBBI", blob, o)) for o in range(0, len(blob), 8)]

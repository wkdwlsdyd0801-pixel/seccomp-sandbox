# Architecture

Policy logic lives in Python (easy to test, never runs inside the sandbox);
the code that runs before the filter is installed is two small C programs.

```
                 build time (trusted)                          run time
 ┌──────────────┐  resolve   ┌───────────────┐  assemble  ┌────────────┐
 │policies/*.json├──────────►│ compiler.py    ├──────────►│ build/*.bpf │
 │extends/remove │  presets  │ dispatch+rules │ bpf.link  └─────┬──────┘
 └──────▲───────┘            └───────────────┘                  │ read
        │ generate                                       ┌──────▼──────┐ seccomp() ┌────────┐
 ┌──────┴───────┐  trace.txt ┌───────────────┐           │ sbx_run (C) ├──────────►│ target │
 │ profile.py   │◄───────────┤ sbx_trace (C) │           │ patch pin,  │  execve   │filtered│
 │ allow + args │            │ ptrace        │           │ NO_NEW_PRIVS│           └────────┘
 └──────────────┘            └───────────────┘           └─────────────┘
```

## Components

| Path | Role |
| --- | --- |
| `seccomplab/bpf.py` | classic-BPF instruction model, `seccomp_data` offsets, labels, linker (`JA` trampolines for jumps > 255), assembler/disassembler |
| `seccomplab/syscalls.py` | x86_64 syscall name -> number table and flag constants (`CLONE_*`, `AF_*`, `PROT_*`) |
| `seccomplab/compiler.py` | JSON policy -> resolved policy (presets, `remove`) -> BPF program (linear or BST dispatch) |
| `seccomplab/emulate.py` | userspace BPF interpreter; unit tests and step counts without a kernel |
| `seccomplab/profile.py` | parse `sbx_trace` output, generate the minimal policy, validate it under `sbx_run`, report over-permission |
| `seccomplab/dockerconv.py` | Docker/moby profile -> seccomplab policy (default caps, amd64, unsupported ops fail closed) |
| `sandbox/sbx_run.c` | loader: read filter, patch exec-pin sentinels, `NO_NEW_PRIVS`, `seccomp(TSYNC)`, `execve` |
| `sandbox/sbx_trace.c` | profiler: ptrace all threads/forks, record syscall counts and selected argument values |
| `targets/` | demo programs, the 13-case escape suite, the benchmark loop |
| `scripts/` | experiments that write `results/*.csv` (escape, profile, bench, docker) |

## Filter layout
Every syscall walks the program top to bottom:

```
A = arch;  A != AUDIT_ARCH_X86_64      -> KILL_PROCESS   (i386 int 0x80)
A = nr;    A >= 0x40000000 (x32 bit)    -> KILL_PROCESS   (x32 ABI)
dispatch on A:
  linear:  JEQ nr1, JEQ nr2, ...         O(n) steps
  bst:     JGE pivot tree, JEQ at leaves O(log n) steps
  -> shared RET block for syscalls whose action needs no argument check
  -> per-syscall block: rules in order, each rule = AND of conditions
       64-bit arg: compare high word, then low word
       32-bit arg: low word only (the kernel ignores the upper half of int)
     first matching rule returns its action
default RET (kill unless the policy says otherwise)
```

## Invariants (enforced in code, checked in `tests/`)
1. The arch check and the x32 check come before any `RET ALLOW`.
2. Every path ends in a `RET`; the last instruction is the default action, and
   `sbx_run` refuses a truncated or oversized filter instead of loading half of it.
3. Linear and BST layouts return the same action for every syscall number and
   argument (differential test through `emulate.py`).
4. Exec-pin sentinels are patched in pairs; an unpaired sentinel aborts.
5. A generated policy is accepted only if the workload, run under it, gives the
   same exit code and stdout as the unfiltered run.
6. Docker conversion never makes a profile looser: skipped entries only remove allows.

## Key design decisions
- **Kill the process, not the thread**: a half-killed multithreaded process can
  hold locks forever; `KILL_PROCESS` makes failures visible and atomic.
- **Exec pinning instead of allowing `execve`**: the loader needs one exec
  after installing the filter. Comparing the path *pointer* (not the string,
  which BPF cannot read) to a fresh `mmap` address makes the allowance usable
  exactly once; after exec that address no longer exists.
- **`clone3` -> `ENOSYS`**: its flags are behind a pointer. `ENOSYS` makes glibc
  fall back to `clone`, whose flags are in a register and can be checked.
- **ptrace profiler over `SECCOMP_RET_LOG`**: the audit log needs root and is
  rate-limited; ptrace works unprivileged and sees every thread.
- **BST only when it pays**: below ~32 syscalls the linear chain is as fast and
  smaller, so `profile.py` switches layout automatically.

## Data flow of an experiment
`make -f build.mk escape` builds everything, then `scripts/escape_suite.py`
runs each escape case natively and under each policy, classifies the outcome
(`ESCAPED`, `KILLED`, `DENIED:<errno>`, `OK`) from exit status and output,
and writes `results/escape_matrix.csv`. `profile` and `bench` follow the same
pattern; CSVs are committed so the README tables can be checked against them.

## Reproducibility and CI
`Dockerfile` pins Ubuntu 24.04 (gcc 13) and `requirements-dev.txt` pins
pytest, so `docker run` reproduces the test suite and escape matrix with one
command as a non-root user. `.github/workflows/ci.yml` runs three jobs with
read-only repo permissions: `test` (build, pytest incl. kernel e2e, demo,
escape smoke run), `docker-compare` (fetch the moby v27.3.1 profile, verify it
is a deny-by-default JSON profile, convert, run the escape suite, upload
`docker_coverage.csv`) and `container` (the one-command Docker run).

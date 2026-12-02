"""seccomplab: compile JSON syscall allowlists into seccomp-bpf programs.

The Python side only *produces* a filter (a flat array of classic BPF
instructions).  Installing it is the job of the tiny C loader in
sandbox/sbx_run.c, so the trusted code that runs inside the sandboxed
process stays a few dozen lines long and easy to audit.
"""

__version__ = "0.5.0"

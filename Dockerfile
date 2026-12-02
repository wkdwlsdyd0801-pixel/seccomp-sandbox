# Reproducible environment for the README results (Ubuntu 24.04, gcc 13).
#   docker build -t seccomp-sandbox .
#   docker run --rm --security-opt seccomp=unconfined seccomp-sandbox
# WHY seccomp=unconfined: otherwise Docker's default filter is stacked under
# ours and the escape suite measures Docker's policy, not the lab's. The
# container keeps no-new-privileges semantics via sbx_run and runs non-root.
FROM ubuntu:24.04

# Toolchain only; libc6-dev ships libc.a for the static W^X target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc make libc6-dev python3 python3-pip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY requirements-dev.txt .
# Pinned test dependency; Ubuntu 24.04's system Python needs the PEP 668 override.
RUN python3 -m pip install --no-cache-dir --break-system-packages -r requirements-dev.txt

COPY . .

# Unprivileged user: escape attempts that "succeed" natively still own nothing.
RUN useradd --create-home lab && chown -R lab /lab
USER lab

# Default: build + full test suite, then the demo and an escape-matrix smoke run.
CMD ["sh", "-c", "make -f build.mk test && make -f build.mk demo && python3 scripts/escape_suite.py --csv /tmp/escape_matrix.csv && cat /tmp/escape_matrix.csv"]

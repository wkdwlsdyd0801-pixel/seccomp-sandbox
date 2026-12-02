# Build helper (named build.mk; run with:  make -f build.mk <target>)
CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -Werror
PY      ?= python3
BUILD   := build

TARGETS := $(patsubst targets/%.c,$(BUILD)/%,$(wildcard targets/*.c))
POLICIES := $(patsubst policies/%.json,$(BUILD)/%.bpf,$(wildcard policies/*.json))

.PHONY: all test demo escape profile bench docker-compare clean

all: $(BUILD)/sbx_run $(BUILD)/sbx_trace $(TARGETS) $(POLICIES)

$(BUILD)/sbx_run: sandbox/sbx_run.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

# Profiler: ptrace-based syscall recorder used by seccomplab.profile.
$(BUILD)/sbx_trace: sandbox/sbx_trace.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

$(BUILD)/%: targets/%.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $<

# *_static targets: linked statically so policies may forbid PROT_EXEC mmaps
# (a dynamic binary's loader needs them to map libc).
$(BUILD)/%_static: targets/%_static.c | $(BUILD)
	$(CC) $(CFLAGS) -static -o $@ $<

$(BUILD)/%.bpf: policies/%.json seccomplab/*.py | $(BUILD)
	$(PY) -m seccomplab.compiler $< -o $@

$(BUILD):
	mkdir -p $@

test: all
	$(PY) -m pytest -q

demo: all
	-$(BUILD)/sbx_run $(BUILD)/minimal.bpf $(BUILD)/hello
	-$(BUILD)/sbx_run $(BUILD)/minimal.bpf $(BUILD)/escape_socket; echo "exit=$$? (159 = 128+SIGSYS)"
	-$(BUILD)/sbx_run $(BUILD)/net_unix.bpf $(BUILD)/socket_families
	-$(BUILD)/sbx_run $(BUILD)/wx_guard.bpf $(BUILD)/wx_escape_static

# Escape-attempt matrix: every case natively and under minimal/container_like/jail.
escape: all
	$(PY) scripts/escape_suite.py --csv results/escape_matrix.csv

# Profile workloads, generate minimal policies, compare with hand-written ones.
profile: all
	$(PY) scripts/profile_workloads.py --csv results/profile_overpermission.csv --gen-dir results/generated

# In-kernel per-syscall overhead: no filter vs linear vs BST, 32..400 syscalls.
bench: all
	$(PY) scripts/bench_overhead.py --csv results/bench_overhead.csv

# Docker's default profile, pinned to a release tag so results are reproducible.
DOCKER_PROFILE_URL ?= https://raw.githubusercontent.com/moby/moby/v27.3.1/profiles/seccomp/default.json
$(BUILD)/docker-default.json: | $(BUILD)
	curl -fsSL -o $@ $(DOCKER_PROFILE_URL)

docker-compare: all $(BUILD)/docker-default.json
	$(PY) scripts/docker_compare.py --profile $(BUILD)/docker-default.json --csv results/docker_coverage.csv

clean:
	rm -rf $(BUILD)

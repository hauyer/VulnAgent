# research-base:m1 — M3 tool layer (extends research-base:m0).
#
# Adds the AFL++ baseline engine (plan 10.2 B0) so the holdout acceptance
# comparison can run "vulnagent track vs afl++ bare run, same CPU time".
# CodeQL/Ghidra land in a later layer (large downloads, see M3 log).
#
# Build:
#   docker build -t research-base:m1 -f docker/research-base/Dockerfile.m3 docker/research-base
# Self-check:
#   docker run --rm --network none research-base:m1 /opt/vatools/selfcheck.py
FROM research-base:m0

RUN apt-get update && apt-get install -y --no-install-recommends \
    afl++ libclang-rt-17-dev \
    && rm -rf /var/lib/apt/lists/*

# afl-fuzz must exist after this layer (self-check asserts it).
RUN test -x /usr/bin/afl-fuzz && test -x /usr/bin/afl-clang-fast

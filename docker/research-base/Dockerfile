# research-base: research-track execution image (V0.7, section 7.1 / appendix C)
#
# Build (M0 acceptance):
#   docker build -t research-base:m0 -f docker/research-base/Dockerfile docker/research-base
# Self-check (must be all green):
#   docker run --rm --network none research-base:m0 /opt/vatools/selfcheck.py
#
# NOTE: CodeQL/Ghidra downloads and Fuzz Introspector pins are completed
# during M1; the M0 image carries the toolchain + kernel supervisor only.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Core toolchain (clang-18 + sanitizers + libFuzzer + build system + jq/ripgrep)
# NOTE: noble ships the sanitizer runtime as libclang-rt-18-dev (there is no
# compiler-rt package); nsjail is NOT in noble's repositories, so
# container-level isolation parameters (--cap-drop ALL --security-opt
# no-new-privileges --network none --pids-limit --ulimit core=0) replace it
# as defense-in-depth (recorded in M0/M1 log).
RUN apt-get update && apt-get install -y --no-install-recommends \
    clang-18 lldb-18 llvm-18 llvm-18-dev llvm-18-tools lld-18 libclang-rt-18-dev \
    cmake ninja-build make pkg-config autoconf automake libtool \
    python3 python3-pip python3-venv ipython3 git ripgrep jq gdb strace ltrace \
    sudo ca-certificates openjdk-21-jre-headless unzip wget \
    && rm -rf /var/lib/apt/lists/*

# Python research stack (pins landed in M1; placeholders kept minimal now)
# pydantic is needed to import vulnagent when the repo is volume-mounted.
RUN python3 -m pip install --break-system-packages --no-cache-dir \
    ipykernel pyyaml httpx networkx pydantic

# vatools library + kernel supervisor (version-locked with the repo)
COPY vatools /opt/vatools/vatools
COPY kernel_supervisor.py /opt/vatools/kernel_supervisor.py
COPY selfcheck.py /opt/vatools/selfcheck.py
# COPY from Windows hosts loses the exec bit; shebangs are set above
RUN chmod +x /opt/vatools/kernel_supervisor.py /opt/vatools/selfcheck.py

WORKDIR /workspace

# The supervisor owns the persistent kernel; containers start headless.
ENTRYPOINT ["/opt/vatools/kernel_supervisor.py"]

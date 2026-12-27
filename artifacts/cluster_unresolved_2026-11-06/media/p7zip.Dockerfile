FROM research-base:libarchive-2026-10-23-deps
RUN apt-get update \
 && apt-get install -y --no-install-recommends p7zip-full \
 && rm -rf /var/lib/apt/lists/*

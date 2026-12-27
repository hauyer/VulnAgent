# libmspack 发现定级：疑似已知漏洞复现，非 novel（CVE 编号未核实）

日期 2026-10-15。对应 artifacts/libmspack_longhaul_2026-10-15/（run-side 文件按约定不写 CVE id，本说明在 docs 侧如实标注）。

> **核实边界（2026-11-03 复核补记）**：本文第 6 行给出的 `CVE-2019-1010305` 来自 2026-10-15 的联网核对记录，**当前产物内没有该编号**，本轮也未重新打开 NVD / 上游 issue / 修复 commit 逐项复核。因此对外表述应写"**疑似已知 CVE，CVE 编号未核实**"，不把该编号当作产物自带事实。

## 结论
闭环独立 fuzz 命中的 `chmd_read_headers` heap-buffer-overflow READ（栈顶 chmd_read_headers→chmd_real_open），按 2026-10-15 的核对记录对应**已公开漏洞（记录编号 CVE-2019-1010305；该编号未在运行产物中落盘，本轮未独立复核）**（2019 年由 fuzzing 在 issue #27 报告，修复 commit 2f084136）。这是"复现已公开漏洞"，不是 0day，不宣称 novel。

证据：NVD 条目 + 上游 issue #27（含 ASan trace/PoC）+ 修复 commit + Debian LTS / Ubuntu USN 公告齐全（高证据等级）。

## 根因归因修正（重要）
本实验 analyzer 把根因归为"PMGL chunk_size 取自 HS1 头、缺最小尺寸校验"。逐版核对上游源码后，该最小校验 `chunk_size < pmgl_Entries+2` 在 v0.9.1alpha(2018-11)/v0.11alpha/master 一直存在。真实根因是同函数 chmd.c:486 系统文件名 `memcmp(&name[33],...)` 不看长度的越界读。教训：crash_signature 给出的栈键正确（同根因同键），但 analyzer 对"缺哪道校验"的归因需要对照修复 commit 才能下结论，不能只看分配点。

## 旁证
- 与 CHM/TOLOWER off-by-one（CVE-2018-14682，lzxd.c）、CAB 越界读（CVE-2017-11423，cabd.c）、PMGL chunk-number off-by-one（CVE-2018-14679）均不同。
- kyz/libmspack 无 "v1.0" tag（v1.x 是 cabextract 的 tag）；本实验 checkout 的是 2019-02 前的旧快照，命中当时未修的 chmd_read_headers OOB read。

## 对闭环的意义
端到端闭环（裸字节 fuzz → crash_signature 归约 → ReplayJob 同输入重放 → vuln-vs-fixed 对照 → Verification 独占 CONFIRMED）被验证可工作；但命中的是已知旧 bug。下一步冲 faad2/wasm3 时以"能否在未被系统性 fuzz 的面出真候选"为标准。

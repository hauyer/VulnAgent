# VulnAgent 0day 能力增强 — M0/M1 落地记录（2026-10-12）

依据：《VulnAgent_0day能力增强开发方案_2026-10-12.md》（V0.7 Harness-First 自主漏洞研究内核，下称"方案"）。
分支：`feature/0day-harness`。本记录只陈述已发生事实与已验证结果，能力结论按方案"已验证 vs 宣称"分级。

## 1. M0 落地（commit `599aed1`）

方案 §5.1/§7/附录 B 的骨架层，已提交：

| 模块 | 落地内容 | 验证 |
| --- | --- | --- |
| `contracts/research.py` | Budget / HypothesisRecord（**强制可执行证伪条件**）/ Journal / ResearchCheckpoint | 契约测试 13 项 |
| `tools/inventory.py` | ToolInventory 加载 + TargetProfile 过滤（`configs/tools/tool_inventory.yaml`，13 条 / 10 域，每域唯一 primary） | 测试 11 项 |
| `harness/*` | ResearchKernel 门面、KernelBackend 协议、进程组墙钟硬杀、ACI guard、workspace/snapshot/watcher/audit/session、wsl_docker 命令构造层 + local_subprocess 教学兜底 | `tests/harness/` 在该记录时点通过（当时未记录 passed 计数，故不写"全绿"） |
| `docker/research-base/` | Dockerfile + kernel_supervisor + selfcheck + vatools 库 | 镜像待构建（见 §4） |
| `settings.py` | `research_track_enabled=false`（默认关，课程轨不受影响） | — |

仓库修正：`.gitignore` 原 `tools/` 误伤 `src/vulnagent/tools/` → 改为 `/tools/`。

## 2. M1 落地（commit `3555954`，20 文件 / +1491 行）

方案 §8.3 工作项 1–8 中代码侧全部完成：

| 工作项（§8.3） | 落地 | 说明 |
| --- | --- | --- |
| 1 codeql_adapter | `tools/codeql_adapter.py` | `database create` + `analyze`（security-extended）+ SARIF 解析 → findings/evidence 指针 |
| 2 ghidra_adapter | `tools/ghidra_adapter.py` | analyzeHeadless + export post-script，解析 functions/calls/strings |
| 3 fuzz_adapter (libFuzzer) | `tools/fuzz_adapter.py` | clang++-18 + ASan/UBSan + `-fsanitize=fuzzer` 编译 → 运行 → **复用现有 `fuzz/libfuzzer.py::parse_libfuzzer_output`**（不重复解析）→ crash input 自动成 FUZZ_INPUT 证据 |
| 4 fuzz_adapter (AFL++ QEMU) | `tools/fuzz_adapter.py`（`aflpp_qemu` 映射同实现） | M1 共享动作面，真实跑通待镜像 |
| 5 coverage + introspector | `tools/coverage_adapter.py` + `tools/introspector_adapter.py` | llvm-cov export 边覆盖；可达性−覆盖差值 |
| 6 triage_adapter | `tools/triage_adapter.py` | ASan/UBSan/libFuzzer 分类 + 稳定 stack hash；exploitability 仅"initial_only"，不越权 |
| 7 symbol_adapter | `tools/symbol_adapter.py` | 有界取码（每读 ≤4k 字符 + file:line 锚点），tree-sitter 索引 M1 起可用，无索引时诚实退化为行级搜索 |
| 8 挂载/反馈/证据 | `tools/mount.py` + `tools/feedback.py` + `tools/evidence_map.py` | 按 profile 只实例化可见工具；ACI 四段反馈模板；artifact→冻结 EvidenceType 映射（§5.4 可靠性 0.3–0.95） |

**正交性与诚实暴露**：
- `bandit` / `radare2` 旧链路不在 `_ADAPTER_FACTORIES`，从 AI 可见面消失（测试断言）。
- M2/M3 才落地的能力槽以 `available=False` 诚实暴露（angr/memory/frida stub，`run()` 返回 `unavailable` + recovery_hint），AI 看到的不是幻影工具。
- `mount_for_profile` 对无实现的 inventory 条目抛 `MountError`（不静默吞掉）。

## 3. 测试与验收现状

| 项 | 数值 |
| --- | --- |
| `tests/tools` | **27 passed**（inventory 11 + adapters + mount/feedback/evidence） |
| 走查脚本冒烟 | `tests/experiments/test_run_practice_target.py` 1 passed（fake runner，全链编排顺序断言） |
| 全量回归 | **1119 passed / 3 skipped**（M0 基线 1102，净增 17） |
| 清单 ≤1500 token | `test_mount_c_source_rebuild_exposes_only_relevant_tools` 断言 `serialized_tokens <= 1500` ✅ |
| bandit/radare2 消失 | `test_bandit_and_radare2_absent_from_ai_visible_surface` ✅ |
| AI 可见工具签名 ≤15 | 挂载面 = 6–7 个（源码 C/C++ 画像），符合约束（断言覆盖） |

端到端走查脚本：`experiments/research/run_practice_target.py`（建库→查询→SARIF 入证据→编译 harness→fuzz→EvidenceWatcher 自动登记→llvm-cov→coverage 入证据→manifest），fake runner 冒烟通过；**真实目标跑通待镜像就绪**（§4 阻塞）。

## 4. 环境事实与镜像验收（已打通）

| 事项 | 结果 |
| --- | --- |
| Docker Desktop 29.4.0 + `docker info` | READY |
| buildkit `docker build` | **不可用**：`auth.docker.io` token 端点连接被拒/超时（199.96.59.19 / 69.171.242.11 两次不同 IP） |
| legacy builder（`DOCKER_BUILDKIT=0`） | **可用**，镜像 `research-base:m0` 构建成功 |
| 镜像自检（M0 验收门） | **SELFCHECK PASS**（clang-18+ASan+UBSan+libFuzzer / jq / rg / gdb / vatools / pyyaml / httpx / networkx / ipykernel） |

构建过程中修复的镜像真实问题（M0 未验证即提交，镜像冒烟暴露）：

| 问题 | 修复 |
| --- | --- |
| `compiler-rt-18` / `compiler-rt` 包不存在 | → `libclang-rt-18-dev`（noble 的 sanitizer runtime 包名） |
| `nsjail` 不在 noble 源 | 移除包，由容器隔离参数（`--cap-drop ALL` / `no-new-privileges` / `--network none` / `--pids-limit` / `--ulimit core=0`）替代纵深防御，注释 + 自检说明已同步 |
| `exec format error`（entrypoint 不可执行） | 脚本补 `#!/usr/bin/env python3` + Dockerfile `RUN chmod +x`（Windows COPY 丢执行位） |
| 自检 probe 链接失败 | probe 改定义 `LLVMFuzzerTestOneInput`（`-fsanitize=fuzzer` 链接必需，不能只有 main） |
| 容器内缺 pydantic | 镜像 pip 安装补 `pydantic`（挂载 /repo 后 import vulnagent 需要） |

## 5. 真实端到端走查（M1 验收，已闭合）

练习目标 1：**tinyxml2**（源码类）。命令（host）：
`docker run --rm --network none -v artifacts\practice:/practice -v <repo>:/repo -w /practice --entrypoint /bin/bash research-base:m0 -c "PYTHONPATH=/repo/src python3 /repo/experiments/research/run_practice_target.py --target /practice/tinyxml2 --harness /practice/harness/fuzz_xml.cpp --db /practice/db --corpus /practice/corpus --evidence-dir /practice/artifacts --manifest /practice/manifest.json --task-id demo-tinyxml2 --fuzz-seconds 60"`

结果（120s 运行实测 / 60s 复测）：

| 阶段 | 结果 |
| --- | --- |
| CodeQL | 未安装 → 诚实降级跳过（`command not found: codeql`，脚本继续） |
| harness 编译（clang++-18 + ASan/UBSan + libFuzzer） | 成功 |
| fuzz | **runs=449,434 / cov=1288 / corp=266**（120s）；复测 93,207 / cov=1284 |
| 崩溃 | 无（tinyxml2 当前无已知漏洞，无崩溃是正确结果） |
| EvidenceWatcher | 扫描 0 崩溃产物（正确）；fuzz 统计以 tool_result 证据入库 |
| manifest | 生成，含 evidence_ids |

走查过程中修复的链路真实问题：①`run_guarded` 墙钟硬杀后二次 `communicate()` 返回空 → **runs=0 丢输出**；重写为"读任务永不取消 + kill 后 EOF drain"，runs 从 0 → 449,434；②命令不存在抛裸 `FileNotFoundError` → `default_runner` 归一为 exit 127（适配器走降级路径）；③include 路径只加 `target/src` → 改为目标根 + 所有含 `.h` 的子目录；④harness 链接缺库源码 → 自动纳入目标下 `.cpp/.c`；⑤容器产物随 `--rm` 丢失 → evidence-dir/manifest 挂载到 host 持久目录。

练习目标 2（小型 ELF，二进制域）**未跑**：镜像未装 CodeQL/Ghidra/AFL++（M1 环境工作项"CodeQL/Ghidra 下载完成于 M1"未执行——下载量大且依赖网络到 GitHub）。作为 M1 环境遗留项记录，不阻塞 M2 开工；闭合路径：镜像补装 CodeQL/Ghidra（或远程 Linux runner）后跑 `ghidra.decompile` + `aflpp_qemu` 冒烟。

## 6. 下一步

1. 镜像内补装 CodeQL/Ghidra/AFL++（M1 环境遗留），闭合二进制域练习目标 2。
2. M2（方案 §8.4，8 人日）：`research/loop.py` 状态机 + 四角色 prompt + harness 合成（OSS-Fuzz-Gen 式）+ 模型路由与 ResearchBudget + 快照恢复；memory adapter 由 stub 转 Librarian 实现。
3. M2 验收前，M1 遗留的真实二进制端到端须先闭合。

## 7. 诚实声明

- "0day 发现能力"本期仍未承诺：L1 保底（持出真实开源小目标独立发现）在 M3 才验收。
- 本记录"已验证"：单元/冒烟测试、镜像自检、tinyxml2 真实 fuzz 链路（runs/cov/corp 为容器内实测数字）；"未验证"：CodeQL 建库、Ghidra 反编译、AFL++ QEMU、二进制域目标（镜像未装，遗留项）。

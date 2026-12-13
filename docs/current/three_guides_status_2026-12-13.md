# 三份指导的落地状态（2026-12-13）

本文件按第三份指导的 S1-S5 给出真实状态。只有已执行并留下产物的事情写“完成”；缺模型配额、缺工具或未执行的实验写“未完成/阻塞”，不把单测通过当作验收通过。

## S1：先补 Phase 2/3 断点

已完成：

- `VerificationAgent` 新增可选 `patch_llm`，`_run_patch_verification()` 原样传给 `PatchVerificationPort.verify_and_patch(..., llm=...)`；bootstrap 只在非 `mock` profile 注入。测试 `tests/system/test_patch_verification_main_chain.py` 10 passed。
- `semantic_code_index.py` 增加纯 stdlib BM25 初筛（默认 `top_k=0` 关闭，启用时 4,000→250），缓存路径按查询分片，telemetry 记录 `before/after`；测试 28 passed。
- 真实容器 T0-T4：`42123` 与 `40617` 均得到 `verified=true`、`fix_validated=true` 的证书；PoC 退出码 1→0，LSan clean，行为收据 2/2。入口 `experiments/run_t0_t4_container_acceptance.py`，证据 `docs/current/t0_t4_container_acceptance_2026-12-13.md`。
- 负向：删除一个输出文件返回 `observation_output_missing`，翻转日志一个字节返回 `observation_log_digest_mismatch`，汇总均 `unverified`。

未完成：

- 两例的补丁来自上游修复提交，不是本系统自主生成；S1 只证明容器验收与严格收据链路。
- `ContainerPatchValidator` 对不打印 `INITED` 的 fuzzer 仍可能得到 `ft_baseline=null`；`null` 保持未知，不补 0。

## S2：L1 接真实源码与容器

已完成：

- `experiments/run_patch_loop.py --generator investigator` 从 `-vul` 镜像只读导出 `/src/<project>`，接入 `InvestigatorPatchGenerator` 与 `WorkspaceCodeBrowser`；不再把调查器只留在单测里。
- `audit_patch_semantics` 新增 `hardcoded_poc_guard` 与 `assert_removed_or_disabled`：字面量 PoC 长度特判、删除/禁用 assert、`#define NDEBUG` 都会被拒；测试 `test_container_patch_loop.py` 覆盖。
- 新增 `WarmArvoContainer` 与 `PatchInvestigator.probe_runtime_values`：无 gdb 时通过临时 `VA_PROBE`、热容器增量编译、原 PoC 重放取得真实变量值，`finally` 恢复源码并重编。42123 实测 `attribute.second=6` / `accessors.size()=4`；详见 `warm_runtime_and_llvm_cov_2026-12-13.md`。
- `inspect_asan_stacks(refresh=True)` 在 42123 真实重跑得到 `LoadFromString` 5769:60 的 `heap-buffer-overflow` 崩溃栈；`run_upstream_tests()` 在该镜像诚实返回 `unavailable`（无内置测试目标）。

未完成：

- 未实现 Patch Stress-Tester。
- `max_rounds=4` 的 4-6 个 ARVO 新旧生成器配对没有执行：当前未开启远程模型授权/配额，不能伪造模型轨迹。

## S3：L2 覆盖前沿与热容器

已完成：

- `parse_print_coverage` 修复真实 libFuzzer stats 行解析：`COVERED_FUNC: hits: ... /src/x.c:12` 现在保留尾部 `file:line`，不再把 `hits:` 当符号；测试 8 passed。
- 在 `42123` 修复容器上真实执行 `-runs=0 -print_coverage=1`：解析 39 个覆盖位置，映射 31 个源码位置；小语料下前沿候选为 0，未伪造增益。产物 `artifacts/experiments/frontier_42123_real_20261213/`。
- 新增 `WarmArvoContainer.collect_llvm_coverage()` 与 `ContainerSymbolizer`：42123 真实 `llvm-cov` 得到 3168 条 branch、178 个已覆盖行；`tiny_gltf.h` 过滤后 2 条真实前沿（`5454 if (err)`、`5469 if (err)`）。产物 `artifacts/experiments/warm_probe_42123_20261213/work_cov2/` 与 `frontier_tinygltf.json`。
- 覆盖构建失败时仍恢复普通 ASan 二进制；崩溃 PoC 路径覆盖率未取得，原因与负向证据见 `warm_runtime_and_llvm_cov_2026-12-13.md`。

未完成：

- 未实现 `FrontierBranchFlipper` 与三轮 `FrontierDeltaVerifier`。
- 未写 3 个合成 C 靶机，未做 300s×n=3 难靶配对。

## S4：L3 图与探索器

已完成：

- 修复 `_build_js_call_graph()` 只扫函数声明同一行的问题：现在用 `extract_symbol_spans` 的完整函数体，多行 JS/TS 函数能产出真实调用边；`test_call_graph.py` 5 passed。
- `WorkspaceCodeBrowser` 挂载 `code.repo_map`、`code.trace_calls`、`code.prove_micro_poc`；`MultiPerspectiveExplorer` 两个方向都能看到前两个工具，micro-PoC 无 runtime 时明确 `unavailable`。测试 6 passed + 7 passed。
- 42123/40617 的行为套件在 `--network none` 容器内通过 `docker exec` 执行，是真实无网运行，不是 mock runtime。

未完成：

- 未在 `project_overlap == []` 的 ≥20 项目留出集上跑配对，没有 Top-5 精确率/召回率。
- 微复现仍缺目标级真实 runtime；浏览器工具只是把无 runtime 状态显式化。

## S5：L4 与终验

已完成：

- `EscalationCallBudget` 的 3 次硬上限与预算耗尽语义此前已提交。
- 契约门禁 `tests/contracts` 33 passed；架构门禁 191 passed（含 M2/M4/verification/research）；前端 `npm run lint` 与 `npm run build` rc=0。
- 课程证据审计 10/10 严格根、官方原件缺失 0；`build_course_delivery.py --check` 返回 `CHECK OK`（6 条 legacy 案例 8 字段缺失是警告，不是失败）。

未完成：

- 独立强推理 provider + `SpendLedger` 配额 + 主链 `escalation_llm` 注入没有接通；当前 `CodeAuditAgent` 没传 `escalation_llm`，不能声称 L4 已生效。
- Skeptic 1.5 轮工具仲裁辩论未实现。
- 50 个 research 孤岛没有实际归档/合并/删除；只做只读盘点。
- 全仓 pytest 在新增热容器/探针代码前为 **5971 passed, 12 skipped, 0 failed**
  （`artifacts/experiments/pytest_full_20261213_final2.log`）；本次新增代码后尚未重跑全仓，
  只跑了定向 49 passed 与契约/架构 112 passed。

## 一句话结论

S1 的真实容器验收已经落地；S2 的 L1 运行时探针与 S3 的真实 llvm-cov 前沿已在 42123 上跑通，但仍缺 Stress-Tester、6 靶真配对、3 个合成 C 靶机、300s×n=3 难靶、20 项目留出集、L4 强推理与 50 孤岛清理；这些不能写成全部完成。

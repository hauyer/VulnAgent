# 三份指导的落地状态（2026-12-13，离线阶段封板）

本文件按三份指导的 S1-S5 给出真实状态。只有已执行并留下产物的事情写“完成”；缺模型配额、缺工具或未执行的实验写“未完成/阻塞”，不把单测通过当作验收通过。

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

已完成（Battle 1）：

- 新增 `src/vulnagent/verification/patch_stress_tester.py`：确定性边界变体 + 30 秒定向 libFuzzer 复测 + 可选 LLM 语义插槽；判定 `clean` / `bandaid_patch_bypassed`。
- 42123 干净补丁 `clean`，伪补丁 `bandaid_patch_bypassed`（4 个变体击穿）。
- 40617 上游“干净补丁”本身 `bandaid_patch_bypassed`：只修原 PoC，Layer B 30 秒 fuzz 仍触发 `memcmp`/`exif_data_load_data` 堆越界；`len < 2` 保护缺失导致 `ds = len - 2` 下溢。详见 `battle1_battle2_offline_2026-12-13.md`。

未完成：

- `max_rounds=4` 的 6 个 ARVO 新旧生成器配对没有执行：当前未开启远程模型授权/配额，不能伪造模型轨迹。
- `PatchStressTester` 目前由 `experiments/run_stress_tester_offline.py` 真实调用，尚未默认注入 `ContainerPatchVerificationAdapter`；默认开启会额外起容器和 30 秒 fuzz，需单独预算。

## S3：L2 覆盖前沿与热容器

已完成：

- `parse_print_coverage` 修复真实 libFuzzer stats 行解析：`COVERED_FUNC: hits: ... /src/x.c:12` 现在保留尾部 `file:line`，不再把 `hits:` 当符号；测试 8 passed。
- 在 `42123` 修复容器上真实执行 `-runs=0 -print_coverage=1`：解析 39 个覆盖位置，映射 31 个源码位置；小语料下前沿候选为 0，未伪造增益。产物 `artifacts/experiments/frontier_42123_real_20261213/`。
- 新增 `WarmArvoContainer.collect_llvm_coverage()` 与 `ContainerSymbolizer`：42123 真实 `llvm-cov` 得到 3168 条 branch、178 个已覆盖行；`tiny_gltf.h` 过滤后 2 条真实前沿（`5454 if (err)`、`5469 if (err)`）。产物 `artifacts/experiments/warm_probe_42123_20261213/work_cov2/` 与 `frontier_tinygltf.json`。
- 覆盖构建失败时仍恢复普通 ASan 二进制；崩溃 PoC 路径覆盖率未取得，原因与负向证据见 `warm_runtime_and_llvm_cov_2026-12-13.md`。

已完成（Battle 2）：

- 新增 `FrontierDeltaVerifier` 与 3 个合成 C 靶机（`magic_crc`、`nested_tlv`、`state_machine`），真实热容器 60 秒纯 fuzz vs 3 轮前沿闭环。
- 结果：纯 libFuzzer **0/3 崩溃**，前沿 **3/3 崩溃**；`summary.json` 为 `artifacts/experiments/synth_frontier_20261213/summary.json`。
- 边界：靶机是合成的，含 64 KiB 最小长度、64 字节授权标签和 FNV gate；不能外推为真实 ARVO 目标。

未完成：

- 300s×n=3 难靶配对未执行。
- `LLVM_PROFILE_FILE=/ws/%c.profraw` 尚未验证，不写成已支持。

## S4：L3 图与探索器

已完成：

- 修复 `_build_js_call_graph()` 只扫函数声明同一行的问题：现在用 `extract_symbol_spans` 的完整函数体，多行 JS/TS 函数能产出真实调用边；`test_call_graph.py` 6 passed。
- `call_graph` 新增 TS/JS `import { a as b }`、默认/namespace 别名解析，以及 `state/store/session/db/cache.write|set|put|save` ↔ `read|get|load` 的两阶段 `state_bridge`；文本级导航提示，不是语义证明。
- `WorkspaceCodeBrowser` 挂载 `code.repo_map`、`code.trace_calls`、`code.prove_micro_poc`；`MultiPerspectiveExplorer` Turn-0 自动注入 `repo_atlas`，telemetry 记录 packages/chars；浏览器无 `repo_map` 或 atlas 异常时只记 `repo_atlas_error`，不阻断探索。
- 新增 `MicroSandboxRuntime`：Python/Node 5 秒子进程、临时工作目录、无目标文件写入；5 类守卫真样本验证，`code.prove_micro_poc` 不再恒返 `unavailable`。测试 7 passed，定向合计 24 passed。
- 42123/40617 的行为套件在 `--network none` 容器内通过 `docker exec` 执行，是真实无网运行，不是 mock runtime。

未完成：

- 零重叠留出集只冻结了 **8 个仓库**（排除训练+P6）和 **13 个仓库**（允许 P6），无法满足“≥20 个独立未见项目”；不把别名当独立项目凑数。详见 `battle3_offline_2026-12-13.md`。
- 没有执行旧基线 vs 新 L3+L4 的真配对，因此没有 Top-5 精确率/召回率。

## S5：L4 与终验

已完成：

- `EscalationCallBudget` 的 3 次硬上限与预算耗尽语义此前已提交。
- `settings.py` 新增 `ESCALATION_API_KEY/BASE_URL/MODEL/TIMEOUT/MAX_OUTPUT_TOKENS/TOKEN_BUDGET/REQUEST_BUDGET`；`llm/router.py` 注册通用 `OpenAICompatibleLLM` 为 `"escalation"`，使用独立 `SpendQuota(scope="escalation:strong-reasoner")` 并加入 `spend_scopes`。
- `bootstrap.build_agent_registry` / `build_application` 新增可选 `escalation_llm`；`build_research_application` 现在无论是否显式注入主 `llm`，都会从同一 `LLMRouter` 解析 `"escalation"` 并传给 `CodeAuditAgent`；默认 `None`，不自动产生费用。新增 `test_research_bootstrap_injects_escalation_llm_into_code_audit`。
- `SkepticVerifier` 实现 1.5 轮仲裁：只在初级 `refuted` 且确定性引文检查失败时最多发一次；只接受同机制修正，新机制/空回答保留 `uncertain + downgraded + deterministic_check_failed:*`。测试 22 passed。
- 修复长任务 checkpoint 身份回归：`_default_code_browser_factory()` 的闭包使 `code_audit` 指纹不完整，resume 返回 `agent_identity_incomplete:code_audit`；改为模块级无闭包 `_micro_poc_code_browser`，`component_fingerprint.complete=true`。`test_checkpoint_inventory.py` 14 passed，真实子进程 resume 测试 1 passed。
- `repo_atlas` 增加可选失败隔离：浏览器无 `repo_map` 或 atlas 构建异常只记 `repo_atlas_error`，不阻断探索；`test_m4_multi_perspective_explorer.py` 6 passed，新增 A/B prompt 注入与 telemetry 断言。
- 契约门禁 `tests/contracts` 33 passed；架构门禁 79 passed，合计 112 passed。
- `tests/system/test_patch_verification_main_chain.py` + `tests/verification` 360 passed。
- 课程证据审计 10/10 严格根、官方原件缺失 0；`build_course_delivery.py --check` 返回 `CHECK OK`（6 条 legacy 案例 8 字段缺失是警告，不是失败）。

未完成：

- 该段记录的是 S5 当时的离线状态：当时没有真实 `REMOTE_*` 凭据，`"escalation"`
  只完成构造与预算注册。Battle 1 的两靶真配对已在 S6 补跑；`"escalation"` 仍未被
  真实调用，Battle 2/3 真跑仍未开始。
- research 孤岛审计升级为 `research-islands/2`：35 个无非 research 直接 importer，其中 17 个经 research 内部依赖可达、18 个仅测试引用、0 个完全无引用；18 个 `test_only` 模块未删除/归档，避免把静态未引用误判成无用。
- 全仓 pytest 已用修复后的代码重跑：**6007 passed / 12 skipped / 0 failed**（1997.97 秒，日志 `artifacts/experiments/pytest_full_20261213_final3.log`）；前端 `npm run lint`、`npm run build`、`npm run test:frontend`（20 passed）通过。

## S6：Battle 1 真配对实测（2026-12-13 夜）

已完成（真实付费调用，账本可查）：

- 40617 与 42123 的 `legacy` vs `investigator` 配对已跑；调查臂带暖容器
  `runtime` 注入与压力门回灌，`max_rounds=4`（42123 调查臂 3 轮）。
- 修复两处调查臂阻塞：`max_tokens=2048` 在 reasoning 模型上只回思维链（4/4 轮无 diff）
  改为 4096/4096/8192 阶梯；`root_cause_memo` 必填键未展开（4/4 轮被拒）改为显式
  `required` 与拒绝回传。每轮轨迹落 `investigation.json`。
- 结果：**没有任何补丁拿到 `verified=true`**。40617 legacy 0/4 消除 PoC，调查臂主跑
  0/3（第 4 轮预算耗尽）；补轨迹的单轮调查消除了 PoC，但补丁对所有 APP1 过宽早退，
  压力门仍返回 `clean`，T0–T4 因无功能基线拒绝认证。42123 两臂首轮即给出同一边界检查
  补丁，PoC 4/4 与 3/3 均消除、leak clean，但因 `ft_baseline=null` 全部拒绝认证。
- 用量 100 次 / 427,244 tokens（约 0.43 点），硬顶 3M 未触达；`escalation` 未调用。
- 门禁：`tests/contracts` + `tests/architecture` 112 passed；全仓
  **6010 passed / 12 skipped / 0 failed**（2281.01 秒，日志
  `artifacts/experiments/pytest_battle1_final_20261213.log`）。

未完成：

- 覆盖/功能基线缺失是当前最大阻塞：没有可信 `ft_baseline` 或 `BehaviorReceipt`，
  任何补丁都无法 certified；这不是模型能力问题，也不能用“PoC 不崩”替代。
- 压力门只能测“补丁是否仍被同一类变体击穿”，不能测“补丁是否把功能关掉”；
  40617 的单轮调查补丁就是反例。
- 暖容器 `probe_runtime_values` 已可用，但两靶的所有轮次都没有调用它（工具轨迹只有
  read_lines/search_text/inspect_build_and_harness）；VA_PROBE 的“被使用率”仍需单独
  设计提示或强制前置。
- Battle 2、Battle 3 与终验封板、Word/PPT 刷新仍未开始。

详见 `battle1_patch_paired_2026-12-13.md`。

## 一句话结论

离线硬底座已补齐：Battle 1 压力门在 42123/40617 真容器上跑出“干净/创可贴”两种结论，Battle 2 合成靶机 0/3→3/3 闭环，Battle 3 微沙箱/调用图/Repo Atlas 接线并冻结 8 个零重叠仓库，Battle 4 强推理 provider、研究主链接线、独立预算和 1.5 轮仲裁完成离线验证；同时修复了闭包导致的 `code_audit` checkpoint 身份回归。Battle 1 真配对已实跑（40617/42123 两臂 0 个 certified，42123 PoC 全消除但无覆盖基线），Battle 2/3 真跑、20 项目留出集和 18 个 test-only 模块的逐项迁移仍未开始；这些不能写成全部完成。

## S7：自动功能基线补齐后的 Battle 1 复测（2026-12-13 深夜）

已完成（真实容器 + 真实付费调用，账本与证书可查）：

- 新增 `verification/arvo_behavior.py`：从镜像合法资产筛选 2–8 个 `rc=0` 且无 sanitizer
  的干净样本，`-runs=0` 冻结 `ft_baseline` 并注册 `SuiteCommitment`；补丁后在暖容器
  独立 `run_id` 生产 T0–T4 收据，`run_patch_loop.py` 注入 `ReadOnlyBehaviorReceipts`。
- 42123：调查臂第 1 轮第 8 步自主生成越界检查补丁，`poc 1→0`、`ft 2190→2192`、
  收据 `accepted`、压力门 `clean`，`verified=true / fix_validated=true`。
- 40617：第 1 轮无效（`ds < 8` 在 `ds` 被改写后恒假），第 2 轮强制 `probe_runtime_values`
  后空编辑，第 3 轮自动升级 `deepseek-v4.1-flash` 修出 `if (len < 2 || len > ds) return;`
  （置于 `ds = len - 2` 之前），`poc 1→0`、`ft 633→633`、收据 `accepted`、压力门
  `clean`，`verified=true / fix_validated=true`。
- 40617 的 `ds -= 2` 关解析器伪补丁仍被覆盖率门拒绝（`ft 633→175`），证明
  “rc=0 + 合法样本不崩”不足以认证。
- 395207094（wavpack）与 18140（jsoncpp）：干净基线分别 `ft=1318~1321` 与 `304`，
  但模型两轮均未修成（空计划/预算耗尽/升级配额耗尽），`verified=false`。
  失败原因是没找到正确修复点，不是门禁缺基线。
- 调查循环补齐：重复 diff 短路、失败轮强制探针、提交截止、`plan_has_no_edits` /
  `edit_is_noop` 不终止、主模型连续失败自动升级。
- 门禁：`tests/verification/test_arvo_behavior.py` + `test_patch_investigator.py` 24 passed；
  `tests/contracts` + `tests/architecture` 112 passed。全仓回归未在本轮重跑完。
- 用量：账户本轮 `804,662` tokens（约 0.80 点），`escalation` 30 次配额用尽
  （136,682/300k）；2 条陈旧 `reserved` 仍需回收/对账。

未完成/限制：

- 任务级预算未绑定（S8 已修正）：实验调用账本 `task_scope=unattributed`，`B1_TASK_TOKENS` 不是
  真正硬顶；实际硬顶是 `account:local-gateway` 3M。
- wavpack 的 `ft_baseline` 跨运行漂移 3 个 feature，跨运行固定基线尚未成立。
- Battle 2/3 与终版 Word/PPT 仍未开始。

详见 `battle1_patch_paired_2026-12-13.md` 第 8 节。

## S8：环境扩额与 v3 复测（2026-12-14 凌晨）

- 按新环境把 `escalation` 提到 1.2M/80、任务 500k/50、日 14M/2000，并把在途上限
  恢复为 2；`SpendLedger` 增加 900 秒在途 TTL，陈旧 `reserved` 不再永久阻塞。
- `run_patch_loop` 已真实绑定 `task:<id>`/`run_id`/`agent`；`task:arvo_18140` 与
  `task:arvo_395207094` 都落到 50 次/500k 的配额，修正了 S7 “任务预算未绑定”的限制。
- 395207094 / 18140 各跑 4 轮（14 步、2 轮升级），仍未得到补丁：
  - 18140：第 1 轮无意义空行补丁 `poc_after=1`；第 2 轮 `probe_runtime_values`
    `compile_failed`；第 3 轮升级模型只返回 reasoning，第 4 轮任务 50 次配额耗尽被拒。
  - 395207094：第 1 轮 `edit_path_unsafe`（现已改为可重试）；第 2 轮探针连续
    `compile_failed`；第 3/4 轮升级模型同样 reasoning-only、`llm_error`。
- 失败是模型侧（escalation 的 6–10k reasoning tokens 占满 4096/8192 上限）与探针
  编译反馈问题，不是覆盖率/收据门缺失。当前真实闭环仍为 2/4：42123、40617
  `strict_verified=true`，395207094、18140 `verified=false`。
- 本轮 99 次调用、656,444 tokens（约 0.66 点）；账户剩余 945,021/3M，
  `escalation` 剩余 753,889/1.2M。

详见 `battle1_patch_paired_2026-12-13.md` 8.8。

## S9：整夜 P1–P6 汇总（2026-12-14）

- P1/P2：真实重跑在首个模型请求前被 `usage_unresolved` 阻断；6 靶配对 0/6 执行，不是 0/6 修成。
- P3：18140 显式 judge 干净矩阵 9/9；395 新 PoC 官方差分 3/3 且独立复现，但同根因不入台账；300s 三靶前沿翻转 0/9。
- P4：嵌入 Token 实测/外推 -19.39% / -94.42%；Chat 仅 -0.26% 且压缩器 0 触发，不能归因；KV 暖缓存 82.27%。
- P5：8 仓零重叠 A/B 有效，recall 4/8→5/8、Top-5 3/8→4/8、候选净 +13；L3/L4 实际调用 0；uncovered20 VNext 无效，不能引用 1/20 或 2.31×。
- P6：27 条台账不变、严格合格独立根因仍 10/10；42123/40617 自主证书已入 patch-loop 投影，`strict_verified_count=2`。
- 完整正负结果与成本边界见 `overnight_results_2026-12-14.md`。


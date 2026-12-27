# VulnAgent 8 个 AI 闭环真实验证报告

验证日期：2026-10-16
仓库：`D:\课程设计小学期\VulnAgent`，分支 `feature/0day-harness`
真跑产物：`artifacts/e2e_real_uavs3d_2026-10-16_v2/`（run_id=`5500ea96b7ef4c809ef8`，uavs3d，ASan heap-buffer-overflow）
定向脚本：`experiments/research/closed_loop_verify_2026-10-16.py`（8/8 PASS）

## 0. 关键前提（决定了大部分判定）

`git status` 显示：8 个闭环对应的模块**全部是未跟踪新文件**（`??`），且
`src/vulnagent/automation/discovery.py` 相对 HEAD 有 **+337 行未提交改动**。

```
?? src/vulnagent/automation/harness_repair.py
?? src/vulnagent/automation/crash_minimizer.py
?? src/vulnagent/research/llm_rca.py
?? src/vulnagent/research/cve_lookup.py
?? src/vulnagent/research/artifact_gate.py
?? src/vulnagent/research/crash_cluster.py        (被 discovery.py 以 research.crash_cluster 引用)
?? src/vulnagent/research/coverage_adapt.py
?? src/vulnagent/research/coverage_feedback.py
?? src/vulnagent/research/variant_entry.py
?? src/vulnagent/research/variant_verification_loop.py
?? src/vulnagent/fuzz/harness_repair.py
 M src/vulnagent/automation/discovery.py         (+337/-17)
```

v2 产物 `context.json` 里 `messages[3].payload.metadata.stages` 只有 4 个 key：
`['ingest', 'harness', 'build', 'episodes']`，**没有** `harness_repair` / `seed_gate` /
`harness_coverage_improvement` / `crash_clustering` / `variant`。
v2 产物里 `crash_candidates[0].metadata` 只有
`['authorized','run_id','root_cause_key','input_sha256','replay_context','project_replay','verification_handoff']`，
**没有** `llm_root_cause` / `minimized_poc` / `upstream_audit` / `related_crashes`。

这证明：**v2 真跑用的是加这些闭环之前的旧代码**。当前工作树里的闭环代码写好了、
也接线了，但 v2 那次真跑并没有触发它们。因此下面的判定分两层：
(a) v2 真跑里是否真的闭环；(b) 当前代码逻辑是否被定向测试证明可用。

另一个硬约束：v2 `task.json` 里 `generate_harness=false`，harness 证据显示
`"generator":"template","degraded":true,"reason":"model generation disabled"`，
CLI 日志里只有 1 次 ollama `POST /api/chat 200`（harness 阶段），之后没有 LLM 调用。

## 1. 8 个闭环判定表

| # | 闭环 | 判定 | v2 证据（文件路径 / 字段） | 当前代码接线证据 | 备注 / 断点 |
|---|---|---|---|---|---|
| 1 | 编译错→LLM 重试 ≤3 | **部分生效** | v2 `context.json` stages 无 `harness_repair`；harness evidence `degraded=true, reason="model generation disabled"`；CLI 日志仅 1 次 ollama 200 | `automation/discovery.py:249-285` 循环 `for attempt in range(MAX_REPAIR_ATTEMPTS+1)`，调 `repair_harness_once`；`automation/harness_repair.py:46` `MAX_REPAIR_ATTEMPTS=3` | 循环被 `if client.is_available()[0]:`（discovery.py:249）门控，而 client 在 `generate_harness=false` 时包了 `None`（discovery.py:174）。定向脚本用真 ollama 修好了一个语法错误 harness，且重试计数=3。**逻辑可用，但 v2 没开 `--generate-harness`，所以真跑里没触发。** |
| 2 | coverage 低→LLM 改 harness | **未生效** | v2 `episodes.json:63` `"coverage_status":"unavailable"`、`lines_pct=0.0`；stages 无 `harness_coverage_improvement` | discovery.py:312-359 有内联改进块，但条件是 `client.is_available()[0] AND coverage_status=="ok" AND gap_ratio<0.3`；专门的 `research/coverage_adapt.py` **在 src/ 下没有任何生产调用方**（只被 `tests/unit/test_coverage_adapt.py` import） | 两个断点：(a) v2 coverage 根本不可用，内联块条件不满足；(b) 任务点名的 `coverage_adapt.py` 是孤岛模块，主线不调它。要生效必须先让 llvm-cov 跑通、再把改进块接进 `generate_harness=true` 路径。 |
| 3 | 崩溃后 LLM 根因写 metadata | **部分生效** | v2 全部 4 个 JSON 里 `llm_root_cause` **0 命中**；`crash_candidates[0].metadata` 无此字段 | `automation/discovery.py:423-435` 调 `analyze_crash_root_cause` 并写 `candidate_metadata["llm_root_cause"]={cwe_id,location,mechanism,confidence,source}`；`research/llm_rca.py:135` 实现 LLM+规则兜底 | 断点：v2 跑的是旧代码，这段 +337 行里的逻辑当时不存在。即使 `llm_generate=None`，规则兜底也会写字段——字段完全缺失本身就证明代码没跑。定向脚本用真 ollama 对 v2 round_0.log 跑出 `source="llm", cwe=CWE-416, conf=0.9`。 |
| 4 | LLM 产物验证门 | **部分生效** | v2 stages 无 `seed_gate`；harness 是 template 退化产物，build 走 `EpisodeRunner` 自建（`already_built=False`），没过 gate | `research/artifact_gate.py`：`gate_harness_build` 要求 `rc==0 AND "BUILD_OK" in log`（:59）；`gate_seed_value` 对 `None` 诚实返回 `coverage_unavailable`（:97）。discovery.py:256/335 调 build gate，:308 调 seed gate | build gate 在 LLM build 循环内（v2 没开 LLM）；seed gate 是无条件的但 v2 旧代码没写这个 stage。定向脚本 4 个用例全过：BUILD_OK+rc0 接受、rc1 拒绝、ft 增长接受、ft=None 不冒充 0。**门本身正确，v2 没走到。** |
| 5 | crash 聚类去重 | **部分生效** | v2 `episodes.json` 4 轮全 `crashed:true`，但 `crashes[]` 数组只有 1 条（`root_cause_key="heap-buffer-overflow \| lbac_dec_bin_inline ; ..."`）；pocs/ 只有 1 个 root_cause 子目录 | discovery.py:366-398 用 `crash_state_fingerprint` 分组并写 `stages["crash_clustering"]`；`research/crash_cluster.py:187` 实现 ClusterFuzz 风格 fingerprint，:132 实现 LCS 聚类 | v2 的"4 轮 crash→1 条记录"来自 libFuzzer 自己的 signature 去重（round_1-3 写的 crash 文件名和 round_0 相同），**不是** discovery.py 的 fingerprint/LCS 阶段（该 stage 不在 v2 stages 里）。定向脚本：同根因不同行号→同 fingerprint，不同根因→不同，LCS 聚成 `[[0,1],[2]]`。 |
| 6 | 最小 PoC 裁剪 | **部分生效** | v2 `crashes/crash-c8d7d0ef...` = 64 字节；`pocs/heap-buffer-overflow_.../f5a5fd42....bin` = 64 字节；metadata 无 `minimized_poc` | `automation/crash_minimizer.py:92 minimize_crash` 调 libFuzzer `-minimize_crash=1`，校验 `/workspace/pocs/minimized.bin` 存在且非空；discovery.py:436-447 接线 | v2 的 pocs 文件名是 `input_sha256.bin`（旧代码行为），不是 `minimized.bin`；且 crash 输入本来就是 64B 全 0，libFuzzer 也压不下去。定向脚本证明命令构造正确。**没有真跑 docker 最小化，无法证明产出了更小 PoC。** |
| 7 | 上游 CVE 审计 (OSV) | **部分生效** | v2 metadata 无 `upstream_audit`；grep 不到 osv/CVE 字段 | discovery.py:450 调 `audit_crash(...)`，但 **`http_post=None` 硬编码在 :452**；`research/cve_lookup.py:90` 在 `http_post is None` 时返回 `source="unavailable", novel=False` | 断点：函数本身三态都正确（定向脚本：None→unavailable、空 vulns→novel=True、命中→known+CVE），但生产接线把 `http_post` 写死 None，**永远不会真的请求 OSV**。诚实降级了，但"上游审计"这个闭环实际没闭合，只是记了 unavailable。 |
| 8 | variant analysis CLI 入口 | **生效** | v2 未传 `--variant-patch`，未触发；但 CLI `--help` 实测输出含 `--variant-patch VARIANT_PATCH` | `automation/cli.py:40-41` 定义参数；:73 写进 task metadata `variant_patch_path`；discovery.py:176-206 调 `analyze_fix_patch` 并写 `stages["variant"]`；`research/variant_entry.py` 实现 diff→patched_file/function 提取 | 入口、参数、接线都通，定向脚本对样例 diff 提取出 `src/decoder/parser.c`。注意：更深的 `VariantVerificationLoop`（自动 PoC 验证）只被 `agent_runtime/transcendence_tools.py:226` 引用，**不在主 discovery 链路上**——闭环只到"假设生成"，没到"自动验证"。 |

## 2. 未生效 / 半生效的断点定位

- **Loop 1 断点**：门控在 `discovery.py:174` —— `self.llm if metadata.get("generate_harness") is True else None`。v2 命令行没加 `--generate-harness`/`--model`，repair 循环整体跳过。要真闭环必须 `--generate-harness --model qwen2.5:7b-instruct` 一起开。
- **Loop 2 断点**：(a) `research/coverage_adapt.py` 是孤岛，src/ 无生产 import；(b) 内联块需要 `coverage_status=="ok"`，v2 llvm-cov 没产出 profile（`coverage_status=unavailable`）。
- **Loop 3 断点**：代码是 +337 行未提交改动，v2 跑的是 HEAD 旧码；当前代码本身已正确（真 LLM 测试过）。
- **Loop 4 断点**：build gate 在 LLM build 循环内（v2 关 LLM）；seed gate 无条件但 v2 旧代码没写该 stage。
- **Loop 5 断点**：v2 的去重是 libFuzzer signature 自带，不是 discovery.py 新增的 fingerprint/LCS 阶段。
- **Loop 6 断点**：v2 走旧代码，pocs 命名是 sha256 而非 minimized.bin；最小化命令没在 v2 真跑。
- **Loop 7 断点**：`discovery.py:452 http_post=None` 硬编码——需要注入一个真的 OSV POST 适配器（参考 `cve_lookup.py` 的 `http_post` 协议）才能真查。
- **Loop 8 断点**：入口生效，但 `VariantVerificationLoop` 没接进主链，只在 transcendence 实验工具里出现。

## 3. 定向测试脚本

路径：`experiments/research/closed_loop_verify_2026-10-16.py`
运行：`.\.venv\Scripts\python.exe experiments\research\closed_loop_verify_2026-10-16.py`

覆盖：
- Loop1：真 ollama `repair_harness_once` 修好语法错误 harness；spy LLM 计数验证重试 ≤3。
- Loop3：真 ollama 对 v2 `round_0.log` 做 RCA，返回 `source="llm"`。
- Loop4：4 个 gate 决策用例（BUILD_OK 接受 / rc1 拒绝 / ft 增长 / ft=None 诚实降级）。
- Loop5：同根因不同地址→同 fingerprint；LCS 聚类 `[[0,1],[2]]`。
- Loop6：`minimize_crash_command` 含 `-minimize_crash=1` 和 `minimized.bin`。
- Loop7：三态 audit（unavailable / novel / known+CVE）。
- Loop8：`analyze_fix_patch` 从 diff 提取 patched_file。

结果：8/8 PASS。注意这是函数级/单步验证，没有重跑 Docker e2e。

## 4. 总结

| 判定 | 数量 | 闭环编号 |
|---|---|---|
| 生效 | 1 | #8（variant CLI 入口，假设生成段） |
| 部分生效 | 6 | #1 #3 #4 #5 #6 #7（逻辑已接线且定向测试通过，但 v2 真跑没触发，或某一环硬编码降级） |
| 未生效 | 1 | #2（coverage_adapt.py 孤岛 + v2 coverage 不可用） |

**一句话结论**：8 个闭环里，当前工作树代码层面全部写好并通过函数级真 LLM 测试；但 v2 那次真跑里，没有一个 LLM 闭环真正在 Docker 内被触发——根因是 v2 用了加这些闭环之前的旧代码，且 `generate_harness=false` 关掉了 LLM。要让这些闭环在 e2e 里真正闭合，下一步必须：(1) 用当前未提交代码重跑一次 `--generate-harness --model qwen2.5:7b-instruct --execute --fixed-source ...`；(2) 给 Loop7 注入真 OSV http_post；(3) 把 Loop2 的 coverage 改进接到 coverage 可用的路径上。

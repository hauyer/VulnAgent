# 阶段4 · 开源真实目标 longhaul 挖洞结果（round-2 接线全量验证）

日期：2026-10-13（UTC-7）
分支：`feature/0day-harness`
基础 commit（跑前）：`de8e8ce`；本轮新增提交 `0dd64b8`（runner 预算边界修复）、`525abeb`（harness API 对齐）
镜像：`research-base:m1`，digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`
容器：全部 `--network none`，宿主 Windows 无 ASan，容器内 clang-18 编译 `-fsanitize=address,undefined`
命令（每目标一次）：

```
.venv\Scripts\python.exe experiments/research/run_longhaul.py \
  --target <key> --total-seconds 900 --episode-seconds 300 \
  --max-episodes 16 --workdir artifacts/holdout/work
```

诚信声明：所有数字来自真实运行；run-side `configs/research/holdout_gt.yaml` 保持 `{}`；分级只读 `artifacts/benchmark/gt_sealed/holdout_gt.yaml`（由 verify_holdout 程序消费，人不读 GT 正文）。复现已知漏洞 ≠ 0day；novelty 未核验前不写“新漏洞”。

## 1. 每目标结果表

| target | run_id | eps | fuzz_runs(总) | ft 序列 | 唯一崩溃 | harness 自崩 | origin | 证据门 | 分级(GT) |
|---|---|---|---|---|---|---|---|---|---|
| cjson-1.7.18 | run-4561d918a066 | 5 | ~5.35M | 6097,5971,5853,5957,5967 | 0 | 0 | — | 无 group 不适用 | unknown（GT 未封存） |
| miniz-3.0.2 | run-09bec67938a3 | 5 | ~804k | 2572,2773,2761,2552,2640 | 0 | 0 | — | 不适用 | unknown（未封存） |
| pugixml-1.14 | run-c94ed3b7a84a | 5 | ~6.46M | 6493,6423,6419,6581,6690 | 0 | 0 | — | 不适用 | unknown（未封存） |
| yajl-2.1.0 | run-84a8adcdaf01 | 1 | 9 | 2778 | 1（leak） | 0 | target | enforced ok=True | **known**（命中封存 GT） |
| libyaml-0.2.5 | run-c9b9b1eb05b6 | 5 | ~1.07M | 40879,38528,28535,29914,29171 | 0 | 0 | — | 不适用 | unknown（未封存） |

说明：
- 每目标实际跑满 5 集即被 host 侧 wallclock 预算（900+600=1500s）收尾，`final_state=done`，进程退出码全 0。yajl 在 ep1 即命中崩溃提前停止（崩溃停摆设计生效）。
- `program_map_scanned=true` 对全部 5 目标成立（ProgramModel 接地门真实生效）。
- 4/5 目标 GT 未封存（封存 GT 仅含 yajl + tinyxml2），因此即使出现崩溃也只能判 known/unknown，novel 无法判定——这是当前结论边界。

## 2. 唯一崩溃的复核结论（yajl-2.1.0）

- 崩溃组：stack_hash `35a234f99daa162b`，class=`leak`（LeakSanitizer），origin=`target`。
- 栈首：`#1 context_push yajl_tree.c:117`，`#2 handle_start_map yajl_tree.c:339`。
- 性质：LSan 泄漏 = CWE-404 资源耗尽/DoS，**不是内存破坏**（heap overflow/UAF/double-free）。
- 固定输入重放（replay_verify.py，容器内 vuln vs fixed 构建）：
  - vuln 构建 rc=77 → LEAKED；fixed 构建 rc=0 → clean。`REPLAY_VERDICT: PASS`。
- verify_holdout 对封存 GT：grade=`known`（命中 yajl_tree.c 的 context_push/handle_start_map）。
- 结论：这是人工已验证过的已知 CWE-404 泄漏基线复跑（与 `artifacts/wp8/` 历史结果一致：原版泄漏/补丁版干净）。**不是新发现**，不计入 novel。

## 3. LLM 真实 vs 回退（必须如实区分）

T1=deepseek-reasoner。该模型把正文放在 reasoning_content、content 常为空；本轮未改 adapter（留阶段6统一修），空 content 时系统回退到确定性假设库。

| target | 真实 LLM 假设的 episode | 回退 episode | llm_error 原文 | tokens |
|---|---|---|---|---|
| cjson-1.7.18 | 无（全回退） | ep1-5 全 `h-fallback-*-cwe617` | 每集 `LLMProviderError: deepseek returned empty content` | 8679 |
| miniz-3.0.2 | ep1 `h-lead-1` CWE-125 mz_adler32 块长边界；ep4 `h-lead-4` CWE-125 mz_adler32 越界读 | ep2/5 空 content 回退；ep3 被接地门拒绝（`Lead hypothesis failed symbol grounding: neither source nor sink resolves to a mapped symbol`）后回退 | 见左 | 56855 |
| pugixml-1.14 | ep1-5 全 `h-lead-*`（CWE-122/190 default_allocate 整数回绕，接地到 pugixml.cpp:199-201） | 无 | 无（`llm_error=""`） | 69027 |
| yajl-2.1.0 | 无 | ep1 回退（随即命中泄漏） | `deepseek returned empty content` | 3761 |
| libyaml-0.2.5 | ep1 CWE-122 plain scalar 溢出；ep2 CWE-122 tag URI 长度累加回绕；ep5 CWE-476 版本接口 NULL 解引用 | ep3/4 空 content 回退 | 见左 | 44705 |

不得把 cjson/yajl 的回退轮次表述为“LLM 引导”。真实 LLM 假设只在 miniz(2)、pugixml(5)、libyaml(3) 共 10 个 episode 成立。接地门在 miniz ep3 真实拦截了一次编造符号——这是新接线按设计工作的证据。

## 4. 覆盖率与新接线是否生效

- `-dict=` 通用 token 字典：5 目标均注入（`holdout_tokens.dict`）。
- 按 CWE 定向种子：ep2 起注入 guided 种子目录（zip/xml/json 各自形态）。
- 覆盖率停滞检测：cjson ep4-5、miniz ep5、libyaml ep4-5 触发 stall 计数并注入 diversify 种子。
- 但覆盖率数据点诚实记录：
  - cjson ft 撞顶 ~5900-6100（6097→5967 无增长）；盲 CWE 模板种子不是合法 JSON，解析器早期即拒绝，未抬高覆盖。
  - libyaml ft 从 ep1 的 40879 掉到 ep3-5 的 ~29000：后期注入的是 JSON 形态 CWE 种子，对 YAML 状态机无效。
  - miniz ft 饱和在 ~2600（解压路径覆盖天花板）。
- 结论：新接线（接地门/证据门/字典/CWE 种子/origin 归因/停滞检测）全部真实执行，但**盲 CWE 模板种子对结构化解析器增益有限**——这正是阶段2前沿调研（grammarinator 合法种子生成）要解决的直接证据。

## 5. 总发现数与诚实定级

- L1（已知/已验证能力成立）：**1**（yajl CWE-404 泄漏复现，vuln/fixed 重放 PASS，known 分级）。
- L2（novel 候选）：**0**。本轮没有任何“疑似 novel”崩溃。
- harness 自崩误报：0（origin 归因把 harness 帧与 target 帧正确分开）。
- LeakSanitizer 泄漏与真实内存破坏区分：已区分——yajl 唯一崩溃是 leak（DoS 级），未表述为内存破坏。

## 6. 本轮是否有 novel 候选？证据链到哪一步？

**没有任何疑似 novel 候选。** 唯一崩溃是 yajl 已知泄漏，证据链走到：崩溃（9 次执行即命中）→ 证据门 ok → 固定输入重放 vuln rc=77 / fixed rc=0 → 封存 GT 分级 known。链路上游无 novel。

若未来出现崩溃，到达 L2 还缺：
1. 一个**真实内存破坏**（非 leak）且不命中封存 GT 的崩溃组；
2. vuln/fixed 双构建重放（当前仅 yajl 有 fixed 源码，其余目标缺 fixed 树）；
3. 人工核对上游（是否已公开 CVE / 已修复 / harness 伪影）；
4. 其余 4 目标封存 GT，否则 novelty 无法机器判定。

## 7. 未发现原因分析

1. **预算小**：每目标仅 ~25 分钟 fuzz（5×300s），远低于真实挖洞所需的数小时/数天。
2. **LLM 部分退化**：cjson/yajl 整轮回退；仅 pugixml 全真实、miniz/libyaml 混合。引导强度被打折。
3. **种子无效**：盲 CWE 模板种子非合法输入，覆盖率撞顶；缺 grammar 级合法变异。
4. **GT 缺口**：4/5 目标无封存答案，novel 判定能力本身缺位。
5. 这是 V0.2 能力回路的端到端冒烟，不是饱和挖洞；“未发现”是预算与接线状态的真实结果，不是编造。

## 8. 本轮工程修复（最小增量）

- `0dd64b8` fix(research)：run_longhaul 在预算于 episode 中途耗尽时不再 `illegal transition done->observe` 崩溃；补 mock 回归测试。
- `525abeb` fix(research)：harness 对齐 3.0.2/v1.14 真实 API（miniz 去掉不存在的 entry_open/read/close，改 bounded heap+callback；pugixml select_nodes→evaluate_node_set）。
- `leak_audit.py` 无泄漏 `{"leaks":[]}`；相关 pytest（test_longhaul / test_holdout_track / test_verify_holdout）27+ 通过。

产物：`artifacts/holdout/longhaul_round2/<target>/`（每目标含 longhaul_manifest.json、ep-runs 逐集 manifest+fuzz.log+崩溃证据、yajl replay_report.json）。

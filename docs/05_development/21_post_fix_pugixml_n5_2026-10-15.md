# Post-fix pugixml-1.14 n=5 配对实验（few-shot 短脚本模板 + max_tokens=2048 + reachable filter）

日期：2026-10-15。分支 `feature/0day-harness`，实验代码 HEAD 含 `0e82575`（few-shot + reachable filter）。
目标：验证 prompt 修复后，LLM seed 臂是否相对 no-llm baseline 产生真实边覆盖增益。

## 方法与参数

- 脚本：`experiments/research/run_llm_seed_loop.py --target pugixml-1.14 --episodes 5 --seconds 60`
- 配对：5 个 `--mode no-llm` + 5 个 `--mode llm`，串行执行；每个 run 记录 5 个 episode 的 ft（edge 覆盖），取 `ft_series[-1]` 作为 run 终值。
- 容器：`research-base:m1`，fuzz episode 全部 `--network none`（宿主机 docker 策略强制）。
- LLM：本地 Ollama qwen2.5:7b（instruct q4_K_M）。
- 判定：LLM 臂仅在覆盖停滞（连续 `stall_k=2` episode 增长 < 2%）时被调用；产物先过宿主 AST 门（import 白名单、不 exec），再过容器物化种子，最后用一次 probe episode 做 max-cover 存活选择。
- 统计：两组各 n=5，中位数、Mann-Whitney U（精确双侧，C(10,5)=252 秩分配枚举）、A12 = P(llm > baseline) + 0.5·P(tie)。

## 5×2 ft 表（run 终值 ft_series[-1]）

| run_id | mode | ft 序列 | 终值 ft |
|---|---|---|---|
| llmseed-12a23cfa4b | no-llm | 6998 段 | 6998 |
| llmseed-d24b6dcc17 | no-llm | 6815 6850 6861 6586 6831 | 6831 |
| llmseed-ac4165c09d | no-llm | 6753 6599 6938 6659 6862 | 6862 |
| llmseed-215a000e80 | no-llm | 6854 6846 6824 6828 6857 | 6857 |
| llmseed-d1bdbbf202 | no-llm | 6971 6976 7080 6883 6767 | 6767 |
| llmseed-79b19df99e | llm | … 终值 | 6801 |
| llmseed-cec4ec2ef9 | llm | … 终值 | 7032 |
| llmseed-32c40a8cca | llm | 6758 6919 6742 6814 6762 | 6762 |
| llmseed-1c5493c942 | llm | … 终值 | 6791 |
| llmseed-ee94029775 | llm | … 终值 | 6842 |

## 结果统计

- no-llm 组：[6767, 6831, 6857, 6862, 6998]，中位数 **6857**，均值 6863.0。
- llm 组：[6762, 6791, 6801, 6842, 7032]，中位数 **6801**，均值 6845.6。
- Mann-Whitney U（llm 臂）= **9** / 25，精确双侧 **p = 0.548**（138/252）；单侧 llm 更差 p = 0.274。
- **A12 = 0.36**。

**结论：不显著。** post-fix 后 n=5 配对中 LLM 臂相对 baseline 无可测覆盖增益；点估计方向略偏 baseline（A12<0.5），但远未到显著。n=5 功效低，只能作否定性观察，不能证明等效。

## LLM 臂诊断（5 个 llm run 汇总）

- LLM 脚本调用 **7 次 / AST 拒绝 7 次 / 物化失败 0 次**；注入种子 **0**，存活种子 **0**；崩溃 **0**。
- 每次拒绝原因完全相同：`syntax error: unterminated string literal (detected at line 1/3)` —— 与 pre-fix n=3 的失败模式一字不差。
- 即：`0e82575` 的 few-shot 短脚本模板 + max_tokens=2048 在冒烟脚本上 10/10 通过，但在真实 production prompt 下 0/7 通过。冒烟集与生产 prompt 不等价（生产 prompt 额外塞入 547 个 uncovered 函数名的 feedback 块，7b 在长上下文+长输出下仍在字符串字面量中途截断）。
- `filter_uncovered_for_llm` 本次**未起过滤作用**：每次喂给 LLM 的 uncovered 列表均为 547 个函数（与过滤前一致，启发式退化为原表）。抽样（llvm-cov 符号原名，未 demangle）：
  `_ZNK4pugi13xml_attributentEv`, `_ZNK4pugi13xml_attributeeqERKS0_`, `_ZNK4pugi13xml_attributeneERKS0_`, `_ZNK4pugi13xml_attributeltERKS0_`, `_ZNK4pugi13xml_attributegtERKS0_`, `_ZNK4pugi13xml_attributeleERKS0_` …
  这些大多是 attribute accessor/operator，正是 reachable filter 本应滤掉的类别，但启发式没有命中，按设计退化为原表（避免喂空）。

## 与历史批次对比

| 批次 | n | no-llm 中位 | llm 中位 | U / A12 | p | LLM 注入 | 判定 |
|---|---|---|---|---|---|---|---|
| pugixml pre-fix n=3（1781872 记录） | 3v3 | 6486 | 6420 | — | 0.40 | 0（6/6 AST 拒） | 不显著，零注入 |
| cjson n=10 v2_routesAB（2ba8adf 记录） | 10v10 | 6796 | 6603 | A12=0.20，z=-2.31 | 单侧 0.011 | reachable filter 后仅剩 3 个可滤函数 | LLM 臂**显著更差**，目标已饱和 |
| **pugixml post-fix n=5（本批）** | **5v5** | **6857** | **6801** | **U=9，A12=0.36** | **双侧 0.548** | **0（7/7 AST 拒）** | **不显著，零注入，修复未迁移到生产** |

## 诚实结论

1. prompt 修复（few-shot + max_tokens=2048）在本批**没有产生可测覆盖增益**：5 个 llm run 中位数 6801 对 baseline 6857，p=0.548，不显著。
2. 根因不是统计功效，而是 LLM 臂**实际仍为零注入臂**：7/7 次生成被同一 AST 错误（unterminated string literal）拒绝，与 pre-fix 行为一致。本批 llm 臂在功能上退化为带额外开销的 baseline。
3. 冒烟 10/10 ≠ 生产 0/7：下一步应让冒烟集包含与生产等长的 uncovered-feedback 上下文，而不是再跑同参数配对。
4. reachable filter 对 pugixml 未生效（547 个 accessor 全部喂给 7b），需检查 `filter_uncovered_for_llm` 的符号匹配（当前拿到的是 mangled C++ 名，启发式按 demangled 名字匹配自然落空）。
5. 崩溃数全批为 0；按诚实契约，本批不报告任何漏洞结论。

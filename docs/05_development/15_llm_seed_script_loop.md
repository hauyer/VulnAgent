# LLM 产 seed 生成脚本喂 corpus 闭环（AIxCC/ELFuzz MVP）

日期：2026-10-15　分支 `feature/0day-harness`　HEAD `88bc9f8`
目标：把"coverage 停滞 → T2 产结构化 seed 脚本 → 容器执行 → 回灌 → max-cover 存活选择"这条因果链真正接通，不做 grammar mutator/符号执行。

## 1. 闭环设计

```
episode fuzz (容器, --network none)
   │  ft = 最大 feature/edge 数
   ▼
stalled(ft_series, K, min_growth_pct)?  ── 否 → 下一集
   │ 是
   ▼
T2 (Ollama qwen2.5:7b) 产 Python：def generate() -> list[bytes]
   │  host 只做 ast.parse + import 白名单（禁 os/sys/subprocess/socket/exec/open）
   │  不合法 → 记录失败，绝不执行
   ▼
容器内 run_seed_script.py exec generate() → 写 corpus/<run>/seeds/
   │  （--network none，CPU/内存/PID 受限，单 seed≤64KB，总≤1MB，≤64 条）
   ▼
probe 集：带新 seeds 再跑一集
   │  probe_ft > baseline_ft ? 存活(ELFuzz max-cover) : 丢弃
   ▼
下一集 extra_seeds = 存活 corpus 目录
```

文件：
- `src/vulnagent/llm/input_script_generator.py` — async 生成器（用 `generate_with_usage`，**不再调不存在的 `generate_script`**）+ `host_syntax_check()`（AST 白名单，host 不 exec）。
- `experiments/research/run_seed_script.py` — 容器侧可信执行器（唯一 exec LLM 产物的地方）。
- `experiments/research/run_llm_seed_loop.py` — 薄编排，复用 `run_full_track._run_container_fuzz`，每轮落 `artifacts/holdout/llm_seed_loop/<run_id>.json`。

安全红线：host 对 LLM 产物**只 AST.parse**，绝不 `exec`；脚本只在网络隔离容器里跑；import 白名单纯计算（string/struct/random/math/json/base64/itertools/functools/hashlib）。

## 2. 跑通证据（cjson-1.7.18，真 Ollama 7b）

| run | 模式 | ft 序列 | LLM 脚本调用 | 失败 | 注入 seed | 存活 seed | 崩溃 |
|---|---|---|---|---|---|---|---|
| 74fead51c7 | no-llm 基线 | 5667, 5559, 5505, 5873 | 0 | 0 | 0 | 0 | 0 |
| 2e8ddb7583 | llm（K=2,阈值2%） | 5589, 5641, 5839, 5577 | 0* | 0 | 0 | 0 | 0 |
| 8b3b3e794c | llm（K=1,阈值3%，6集） | 5623, 5742, 5622, 5563, 5585, 5521 | **5** | 1 | 43 | **25** | 0 |

\* 2e8ddb7583 未触发停滞：cjson 在 30s/集的 ft 抖动 ±5%，K=2+2% 阈值太严，最近两集总有一集涨幅 >2%，环没被触发——这是**阈值标定问题，不是环坏了**。

### 8b3b3e794c 逐轮（真闭环）
- ep2：脚本合法（completion 338 tok）→ 容器产 10 seed → probe 5742→5510（降）→ **丢弃**。
- ep3：脚本**语法错**（`}` 不匹配 `(`，line 14）→ host AST 拦截，failures=1，未进容器。
- ep4：脚本合法 → 9 seed → probe 5563→**5629（+66）** → **存活**。
- ep5：脚本合法但产出极小（8 seed 共 96 字节）→ probe 5585→5490 → 丢弃。
- ep6：脚本合法 → 16 seed → probe 5521→**5661（+140）** → **存活**。

## 3. 诚实读数

- **脚本成功率 4/5 = 80%**；唯一失败是 7b 语法错误，被 host AST 门挡在容器外——安全门按设计工作。
- **存活选择按设计工作**：2 批 seed 带来正 ft（+66/+140）存活，2 批（其中一批是无意义小输入）被丢弃。
- **不能宣称覆盖率提升**：cjson 在 30s/集下 ft 在 ~5500–5900 抖动（±5%），+66/+140 落在噪声带内。要显著性需 FuzzBench 口径（多次独立重复 + Mann–Whitney U），本轮不凑数。
- **0 崩溃**：本轮目标是接通因果链，不是挖洞；cjson 在 stage-4 也是 0 崩溃。
- **基线 vs LLM 同预算对比**：两者 ft 中位数都在 ~5600，本轮预算太短、抖动太大，**没有统计显著差异**——如实记录。

## 4. 测试与回归
- 新增 `tests/unit/test_input_script_generator.py` 9 项：fence 剥离、合法脚本通过、disallowed import/call/语法错/缺 generate 全拦截、mock 与 fake-LLM 路径。
- `tests/unit tests/research`：**1061 passed, 1 failed**；唯一失败仍是 `test_wp2_lifecycle_facts.py::test_oob...`（P1-D 对象绑定 WIP，与本改动无关，用户进行中）。

## 5. 顺手修的挡路 bug
C 目标（cjson/yajl）注册了 `.cpp` custom mutator 后，one-shot 构建把 C 源码喂给 clang++，`-std=c++11` 与 C 编译直接报错。本轮把 `.cpp` mutator 限定为 **C++ harness 才链接**（pugixml 不受影响）；C 目标暂跳过 mutator，待做两段式 .o 链接。结构 mutator 本身不在本轮范围。

## 6. 未做项 / 下一步
- **grammar-based mutator**（grammatinator）与结构保持变异：未做，留待下一轮。
- **符号执行 / AFLGo 定向**：未做。
- **显著性对比**：需多次独立重复跑 + A12/Mann–Whitney U，本轮单预算不够。
- **停滞阈值标定**：cjson ft 抖动大，K/阈值应按目标历史 ft 分布自适应，而非拍 2%。
- **多 seed 生成器演化**（ELFuzz 真 max-cover：保留存活生成器、变异下一代）：本轮只做"单脚本存活/丢弃"最小版。
- **P1-D lifecycle 红灯**：用户 WIP，未动。

## 7. 复现
```powershell
# 基线（无 LLM）
.\.venv\Scripts\python.exe experiments\research\run_llm_seed_loop.py `
  --target cjson-1.7.18 --episodes 4 --seconds 30 --mode no-llm
# LLM 闭环（需本地 Ollama）
.\.venv\Scripts\python.exe experiments\research\run_llm_seed_loop.py `
  --target cjson-1.7.18 --episodes 6 --seconds 30 --mode llm --stall-k 1 --min-growth-pct 0.03
```

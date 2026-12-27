# Battle 1 真配对（40617 / 42123）2026-12-13

本文件记录第一次真实付费的 `legacy` vs `investigator` 补丁配对。所有数字来自
`artifacts/battle1_patch_paired_20261213/` 下的证书、轮次记录和 SpendLedger 快照
（`model_usage.json`），没有把“PoC 不再崩溃”写成“已验证修复”。

## 1. 执行口径

- 模型：`deepseek-v4-flash`（北邮网关，`reasoning` 模型），未启用 `ESCALATION_*`。
- 授权：`REMOTE_MODEL_CALLS_ENABLED=true`、`REMOTE_CODE_UPLOAD_ENABLED=true`
  （`chat_contains_source` 默认 True，chat 即源码出境）；embedding/rerank 关闭。
- 预算：`MODEL_DAILY/ACCOUNT_TOKEN_BUDGET=3,000,000`，`MODEL_TASK_TOKEN_BUDGET=640,000`
  （40617 调查臂），余额按差量重定基自 smoke 留下的 1024。
- 目标：本机 `n132/arvo:40617-vul`（libexif，`exif_from_data_fuzzer`）与
  `n132/arvo:42123-vul`（tinygltf，`fuzz_gltf`）。`max_rounds=4`（42123 调查臂为 3）。
- 语料：`artifacts/battle1_patch_paired_20261213/corpus/<id>/seed.bin`，即该靶 PoC 本身。
- 产物：`artifacts/battle1_patch_paired_20261213/<id>-<arm>/`。

## 2. 本轮新增/修改的接线

1. `verification/patch_stress_tester.py`：`run(..., apply_patch=False)`。调查臂的暖容器
   挂载的是调查者正在编辑的源码树，压力门只重建+攻击当前树，不再快照/回滚，避免破坏
   调用者的编辑；`restore_compile_rc` 保持 `None`。
2. `experiments/run_patch_loop.py`：
   - `--runtime-probe`：为调查者启动 `WarmArvoContainer`（挂载导出源码树）并作为
     `runtime` 注入 `InvestigatorPatchGenerator`，这是 `probe_runtime_values` 的真实通道；
   - `--stress-gate`：每轮 `verified` 后对当前树跑压力门；`bandaid_patch_bypassed`
     写入该轮记录、回灌下一轮反馈，并阻止 `strict_verified`；
   - `summary.json` 增加 `generator / runtime_probe / stress_gate / stress_status /
     strict_verified`；仅 `strict_verified` 让进程返回 0。
3. `verification/patch_investigator.py`：
   - 每步改走 `4096(enable_thinking=False) → 4096(reasoning_effort=off) → 8192`
     的有界令牌阶梯。此前 `max_tokens=2048` 在 reasoning 模型上只返回思维链，
     4/4 轮“无 diff”；
   - `tool_schema()` 展开 `root_cause_memo` 的五个必填键；拒绝时回传 `required` 列表。
     此前 4/4 轮因 `root_cause_memo_missing_*` 被拒；
   - 每轮写 `investigator-work/round-N/investigation.json`（工具调用、真实观测、
     编译结果），不再只留补丁。
4. 单测：`tests/verification/test_patch_stress_tester.py` 增加“调用者树不被快照/回滚”，
   `tests/verification/test_patch_investigator.py` 增加令牌阶梯恢复与轨迹落盘断言。

## 3. 结果

| 靶 | 臂 | 轮数 | PoC 消除 | apply/compile | leak | ft_baseline / ft_fixed | verified | 终态原因 |
|---|---|---|---|---|---|---|---|---|
| 40617 | legacy | 4 | 0/4 | 4/4 应用并编译 | not_run | null / null | 否 | `poc_still_triggers`, `regression_gate_failed` |
| 40617 | investigator | 4 | 0/3（第 4 轮 `budget_exhausted`） | 3/3 | not_run | null / null | 否 | 同上；第 4 轮 12 步未提交计划 |
| 40617 | investigator（1 轮，补轨迹） | 1 | 1/1 | 1/1 | clean | null / 171 | 否 | `regression_gate_failed`（无功能基线） |
| 42123 | legacy | 4 | 4/4 | 4/4 | clean | null / 938 | 否 | `regression_gate_failed`（无覆盖基线） |
| 42123 | investigator | 3 | 3/3 | 3/3 | clean | null / 938–939 | 否 | 同上 |

两臂都没有拿到 `verified=true`；**没有任何补丁被认证为修复**。

## 4. 关键发现

1. **40617 的 legacy 臂 4 轮全败且自我重复。** 第 1 轮把 `if (ds < 8) return;` 插进
   `if/else if/else` 链中间，`semantic_audit` 仍判 `passed=true`，容器实测
   `poc_exit_code_after=1`；第 2、4 轮补丁哈希与第 1/2 轮完全相同（build sha
   `8904fdf5…`），只有第 3 轮换了写法，仍未消除 PoC。
2. **40617 的调查臂在修复令牌阶梯后能提交计划，但主跑 3 轮都是无效补丁。** 第 1 轮
   `if (len < 2 || len - 2 > ds)` 插在 `ds = len - 2` 之后，比较恒假；第 2、3 轮
   哈希相同（build sha `2dbce6a8…`）；第 4 轮 12 步预算耗尽。
3. **补轨迹的单轮调查（第 1 轮）消除了 PoC，但不是可接受的修复。** 它写了
   `if (ds < 2) …; ds -= 2; if (len < 2 || len - 2 > ds) …`：`ds` 此时已是 `len - 2`，
   再减 2 后 `len - 2 > len - 4` 恒真，等于对所有 `len ≥ 4` 的 APP1 直接返回。
   T0–T4 因为 `ft_baseline=null`（无功能/覆盖基线）拒绝认证；压力门对它返回
   `clean`（16 个变体 0 崩溃），说明**压力门只能发现“补丁没堵住崩溃”，不能发现
   “补丁把功能关掉”**。
4. **42123 两臂首轮都给出同一边界检查补丁**（`accessors` 越界 + `bufferView` 负值/
   越界），PoC `rc=0`、leak `clean`；但镜像无覆盖基线（`ft_baseline=null`），
   `regression_gates.coverage_not_collapsed=null`，门禁按“缺基线不得视为通过”拒绝。
   这是当前**所有补丁都无法 certified 的最大阻塞**，不是模型能力问题。
5. **上游 40617 参考补丁本身不合格**（`len > ds` 漏 `len < 2`，离线压力门已判
   `bandaid_patch_bypassed`）。本轮没有出现“调查臂修得比上游更完整”的正面证据；
   唯一消除 PoC 的调查补丁是过宽早退，不能算修复。

## 5. 用量（账本实测）

- 100 次 HTTP 尝试、`427,244` tokens（`model_usage.json`）；按 1M ≈ 1 点估算约 0.43 点，
  远低于 3M 硬顶。`escalation:strong-reasoner` 未被调用（30 次 / 300k 未动）。
- 干净窗口：40617 legacy 4 次 / 29,455 tokens。
- 失败尝试计入总量：40617 调查臂首两次（空内容、memo 缺字段）共 33 次 /
  120,179 tokens，是修复前诊断成本。
- 42123 legacy 与 40617 调查臂在时间窗上重叠，未按臂拆分，避免估算冒充实测。

## 6. 复现

环境变量只在执行进程内注入（`_battle1_launcher.py` 从 `.env` 经 `Settings` 读取，
不落盘）。典型命令：

```text
python artifacts/experiments/_battle1_launcher.py --task arvo-40617 --project libexif \
  --image n132/arvo:40617-vul --fuzzer exif_from_data_fuzzer \
  --poc artifacts/experiments/t0t4_script_40617_v2_20261213/poc.bin \
  --corpus artifacts/battle1_patch_paired_20261213/corpus/40617 \
  --crash-log artifacts/experiments/t0t4_script_40617_v2_20261213/poc_before.log \
  --crash-frame "/src/libexif/libexif/exif-data.c:960" \
  --root-cause "<本轮使用的根因描述>" \
  --out-dir artifacts/battle1_patch_paired_20261213/40617-investigator \
  --max-rounds 4 --generator investigator --runtime-probe --stress-gate \
  --stress-fuzz-seconds 20 --stress-variants 16
```

## 7. 尚未完成

- Battle 2（`61235/1972/65393/37575` 纯 fuzz vs 前沿破壁）与 Battle 3（8 仓 L3+L4）
  未开跑。
- 覆盖/功能基线缺失：需要为 ARVO 镜像建立可复现的 `ft_baseline`（或接入可信
  `BehaviorReceipt`），否则任何补丁都无法通过 T0–T4 的 `verified` 门。
- 40617 主跑第 4 轮的 `budget_exhausted` 说明 12 步/轮的上限对长调查偏紧，下一轮
  应调大 `max_steps` 或把计划提交放在更早的步骤。
- 终版 Word/PPT 未刷新（按约定等 Battle 1–3 全部跑完）。

## 8. v2 复测：首次真实自主 `strict_verified`（2026-12-13）

第 4 节的结论在本日第二轮被推翻：补上干净合法套件基线后，42123 与 40617 都由调查臂
自主生成补丁并通过真实容器 T0–T4、覆盖率功能 Oracle 与 `PatchStressTester`。

### 8.1 42123（tinygltf）

- 补丁由调查臂在第 1 轮第 8 步提交（8 次只读工具调用后 `submit_patch_plan`），
  非上游参考补丁。diff sha `b6bc48ea…`，编译后 build `b026008c…`。
- 容器实测：PoC `rc 1 → 0`，LSan `clean`，`ft_baseline=2190 → ft_fixed=2192`，
  `coverage_not_collapsed=true`，`identity_match=true`，T0–T4 收据 6/6 `accepted`。
  证书 `verified=true`、`fix_validated=true`。
- 压力门：24 个边界变体 0 崩溃；Layer B 30 秒 fuzz 30,939 次执行 0 崩溃，`status=clean`。
- 补丁内容为 `accessors` 下标越界 + `bufferView` 负值/越界检查并返回错误，解析仍继续
  处理合法 glTF；`ft` 未塌陷可证。

产物：`artifacts/battle1_patch_paired_v2_20261213/42123-investigator-v5/`，
最终证书 `round-1/patch_certificate.json`，汇总 `summary.json`。

### 8.2 40617（libexif）

- 第 1 轮：模型在 `ds = len - 2` 之后加 `if (ds < 8) return;`，`ds` 已被攻击者可控的
  APP1 长度改写，条件无效；实测 `poc_after=1`、`ft` 仍 633，门禁拒绝。
- 第 2 轮：`poc_still_triggers` 触发强制探针，`probe_runtime_values` 被调用 1 次；
  但本轮编辑在锚定后为空（`edit_is_noop`），未产生新 diff，10 步耗尽。
- 第 3 轮：自动升级到 `deepseek-v4.1-flash`，提交正确修复：
  `if (len < 2 || len > ds) return;` 置于 `d += 2; ds = len - 2;` 之前，
  把 JPEG APP1 声明长度限制在真实剩余缓冲区内。实测 `poc_after=0`、LSan `clean`、
  `ft 633 → 633`、收据 `accepted`、`verified=true`、`fix_validated=true`；压力门
  24 变体 + 30 秒 fuzz 204,686 次执行 0 崩溃。
- 该补丁没有关闭解析器：合法 JPEG 套件的 `ft` 完全不变，`coverage_not_collapsed=true`。

产物：`artifacts/battle1_patch_paired_v2_20261213/40617-investigator-v2/`，
最终证书 `round-3/patch_certificate.json`。

### 8.3 两个反例仍然有效

- 40617 的 `ds -= 2` 关解析器 deny 补丁（第 7 节第 1 条）在新覆盖率门下仍是
  `verified=false`：`ft 633 → 175`，`coverage_not_collapsed=false`。
  这说明“PoC 不崩 + 合法样本 rc=0”不足以认证，必须叠加覆盖基线。
- 40617 第 1 轮的 `ds < 8` 补丁同样被 `poc_still_triggers` 拒绝，未进入认证。

### 8.4 用量与限制（如实记录）

- 42123 v5：8 次远程调用、28,025 tokens（账本按时间窗实测）。
- 40617 v2：25 次调用、196,609 tokens，其中 escalation 10 次、约 113k tokens。
- 两项合计约 0.22M tokens；按 1M ≈ 1 点估算约 0.22 点。账户余额从 2.406M 降到
  2.098M（含窗口外的少量调用）。
- **任务级预算未真正生效（已于 8.8 修正）**：实验直接调用模型时没有运行身份，账本
  `task_scope=unattributed`，`B1_TASK_TOKENS` 只是启动参数；实际硬顶仍是
  `account:local-gateway` / `day:*`。这需要在实验入口绑定 `task:<id>` 作用域，
  否则不能宣称“每靶 200k 硬顶”。
- 账本中仍有 2 条早先被 kill 的 `escalation` `reserved` 记录。它们保留了 token
  预留（未退款），但会让 `MODEL_MAX_INFLIGHT_ATTEMPTS_PER_SCOPE > 0` 的新调用
  报 `inflight_limit`。本轮实验把该上限设为 0 才继续；生产环境还需要“陈旧在途
  原子转 `pending_reconciliation`”的回收流程（不退款、可对账）。

### 8.5 395207094 / 18140：基线已建立，补丁未修成（负面证据）

- **395207094（wavpack）**：干净套件 6 个 `.wv` 种子（`lossy24/mchan/int32/float32/dsd/pcm16`），
  `ft_baseline` 在选择阶段两次为 1318/1319，而第 2 次运行的 validator 同轮测得 1321（见 8.6）。
  两次 3 轮运行均未通过：第 1 轮补丁在 `free(temp_buffer)` 前加 `cxt->wps = NULL`，
  PoC 仍崩（`poc_after=1`）；后续轮次要么空计划（`plan_has_no_edits`）、要么 10 步读满
  （`budget_exhausted`），第 3 轮 escalation 配额耗尽后被拒（`quota_missing_or_exhausted`）。
- **18140（jsoncpp）**：干净套件 `ft_baseline=304`（6 个合法 JSON）。
  第 1 轮提交的 diff 只是在 `match()` 里插入空行，语义无变化，PoC 仍崩；
  第 2 轮预算耗尽，第 3 轮 escalation 配额耗尽被拒。
- 结论：这两靶的失败是**模型没找到正确修复点**，不是基线或门禁缺失；覆盖率门和
  收据链路对它们同样生效（有 `baseline_ft`、有 `behavior_receipt`、有拒绝原因）。
  不把“有基线”写成“已修复”。

### 8.6 新发现的两个工程问题

1. **基线 `ft` 跨运行漂移**：同一组 wavpack 样本两次选择给出 1318/1319，且第 2 次运行的 validator 对同一套件测得 1321；即同一轮内选择器与 validator 的基线也相差 2 个 feature。
   目前门禁只在同一次运行的 baseline 与 fixed 之间比较，结论仍成立；但“跨运行可复现
   的固定基线”还不成立。需要查清是语料加载顺序、镜像内 `-runs=0` 初始化还是
   warm 构建差异，并把套件 manifest 与运行身份绑定后再宣称可复现。
2. **escalation 配额是硬约束**：本轮 30 次/300k 的 `escalation:strong-reasoner` 已用尽
   （30 次、136,682 tokens），后续两个靶的第 3 轮被直接拒绝。升级策略有效（40617
   正是靠它修成），但必须给每轮批次预留额度，不能在前两个靶把升级预算吃光。

### 8.7 本轮总用量（账本实测）

- 账户 `tokens_left` 从 `2,406,127` 降到 `1,601,465`，本轮共消耗 `804,662` tokens
  （约 0.80 点，按 1M ≈ 1 点估算），仍在 3M 会话硬顶内。
- 远程调用总次数新增约 80+；`escalation:strong-reasoner` 从 24 次剩余降到 0，
  `136,682/300,000` tokens。
- 2 个 `reserved` 孤儿仍未处理；它们保留预留、不退款，需要后续对账或陈旧回收。

### 8.8 环境扩额后的 v3 复测（2026-12-14 凌晨）

按用户新下发的运行环境（`ESCALATION_TOKEN_BUDGET=1,200,000`、`ESCALATION_REQUEST_BUDGET=80`、
`MODEL_TASK_REQUEST_BUDGET=50`、`MODEL_TASK_TOKEN_BUDGET=500,000`、`MODEL_DAILY_REQUEST_BUDGET=2,000`、
`MODEL_DAILY_TOKEN_BUDGET=14,000,000`、`MODEL_MAX_INFLIGHT_ATTEMPTS_PER_SCOPE=2`）复测
395207094 与 18140，参数固定 `--investigator-steps 14 --max-rounds 4 --escalation-rounds 2`。
API key 仍只从 `.env` 由 `Settings` 读取、仅进程内注入，未落盘。

本轮先修了三个工程问题：

1. `SpendLedger` 新增 `inflight_ttl_seconds=900`：在途名额只统计 TTL 内的 `reserved`，
   陈旧孤儿保留 token 预留但不永久占名额；新增单测并实测通过。
2. `run_patch_loop.py` 在生成前绑定 `task:<id>`、`agent` 与 `run_id`；账本
   `task:arvo_18140` / `task:arvo_395207094` 分别落到 50 次 / 500k 的真实配额，不再
   `unattributed`。这修正了 8.4 的旧限制。
3. 调查器把 `edit_path_unsafe` 也改为非终止反馈：路径越界时保留本轮提交机会，
   模型可改用树内路径后重交；新增回归用例。

复测结果（两靶均为 v3，真实容器、真实付费调用）：

- **42123 / 40617**：沿用 8.1 / 8.2 已落盘的 `strict_verified=true` 证书，本轮未重跑。
- **18140（jsoncpp）**：基线 6 个合法 JSON、`ft_baseline=304`。
  - 第 1 轮补丁 `e85ba2fb...` 只是在 `match()` 插入空行，语义无变化；`poc_after=1`、
    `ft 304→304`、`verified=false`。
  - 第 2 轮 14 步无 diff；`probe_runtime_values` 返回 `compile_failed`，模型重复提交
    被 `probe_required` 拦住。
  - 第 3 轮升级 `deepseek-v4.1-flash`，13 步后 4 次回退仍只有 reasoning，`llm_error`。
  - 第 4 轮升级时 `task:arvo_18140` 的 50 次任务配额已用尽，直接
    `refused / budget_exhausted / quota_missing_or_exhausted`，没有发出请求。
  - 最终 `verified=false`、`strict_verified=false`、`rounds=4`。
- **395207094（wavpack）**：基线 6 个 `.wv`、`ft_baseline=1322`（同一套件第三次出现
  1318/1319/1322，继续证明跨运行 `ft` 不稳定）。
  - 第 1 轮第 12 步提交越界路径（`edit_path_unsafe`），没有形成 diff；当时该状态仍是
    终止状态，现已改为可重试。
  - 第 2 轮 14 步无 diff；`probe_runtime_values` 连续 3 次 `compile_failed`，
    `submit_patch_plan` 被 `probe_required` 拒绝。
  - 第 3 轮升级后 4 步即 `llm_error`；第 4 轮 13 步后连续 4 次回退仍无 content，
    同样 `llm_error`，无 diff。
  - 最终 `verified=false`、`strict_verified=false`、`rounds=4`。

**失败根因（模型/接入，不是门禁）**：

- `deepseek-v4.1-flash` 在长调查提示下把 6,146–10,259 个 completion tokens 全花在
  `reasoning_content`，`content` 为空；现有 4096/8192 的 `max_tokens` 回退不足以让它
  写出最终答案，4 次回退后本轮记为 `llm_error/no_diff`。这不是覆盖率门或收据门拒绝。
- `probe_runtime_values` 在 18140/395207094 上多次 `compile_failed`：模型给出的行号或
  表达式让插桩源码无法通过镜像自身编译；工具返回了编译尾部，但模型未改对，随后
  又被 `probe_required` 拒绝提交，形成“探针失败—不能提交”的死循环。

**本轮用量（账本实测，时间窗 17:50 UTC 之后）**：

- 99 次尝试、656,444 tokens（其中 18140 50 次/284,493；395207094 49 次/371,951；
  `deepseek-v4-flash` 53 次/373,651，`deepseek-v4.1-flash` 46 次/282,793）。
  按 1M ≈ 1 点估算约 **0.66 点**。
- 账户剩余 `945,021 / 3,000,000`，当日剩余 `11,945,021 / 14,000,000`，
  `escalation:strong-reasoner` 剩余 `753,889 / 1,200,000`。
- 任务配额 `task:arvo_18140` 50/50 已用尽、`task:arvo_395207094` 49/50；
  继续复测同一靶需新增任务作用域或提高任务配额，不能复用已耗尽作用域。

**结论**：Battle 1 的真实自主修复闭环目前是 **2/4 `strict_verified=true`**（42123、40617），
395207094 与 18140 仍是负面结果；不能写成“四靶全修成”。下一轮若继续，应先解决
escalation 模型的最终内容预算与探针编译失败反馈，再谈这两靶。



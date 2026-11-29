# nltk 课程题：完整链路回归跑法（2026-11-27，未启动）

目的：用唯一有真实靶机的课程题，验证这两周 verifier 语义变更（“静态可佐证即可确认” → “只有执行痕迹可确认”，replay 触发条件反转）在真实路径上成立。全程未启动容器、未跑 judge、未读 `benchmark/answers/`。

## 资源预检（已确认，只读）

| 项 | 结果 |
|---|---|
| 镜像 `vulngym/nltk-wordnet:40d0bc1d` | 存在，`sha256:92f91b99…`，269.9 MB，创建于 2026-10-12 |
| `tasks/01-vulngym/src/nltk` HEAD | `40d0bc1d484a3458d6a63ecb5ba4957ab16ba14e` ✓ |
| `input.json` / `judge.py` / `start.py` / `Dockerfile` | 均在 |
| `vendor/VulnGym/examples/evaluate.py`、`data/entries.jsonl` | 均在 |
| `benchmark/answers/01-vulngym/answer.json` | 存在（只查存在性，未读内容） |
| 回放资源 | `judge.py` 内置回放 `GET /SHUTDOWN%20THE%20SERVER`（第 119–122 行），无外部回放文件 |

结论：镜像与回放资源都在本地，不需要构建或下载。

## 四阶段命令（等 Docker 空闲后按序执行）

```powershell
$TASK = "D:\课程设计小学期\20261013课程材料\assessment\benchmark\tasks\01-vulngym"
$RUN  = "artifacts/course_suite/nltk-regression-<utc>"

# 1) harness：起靶机（容器 vulngym-nltk → 127.0.0.1:8000）
python benchmark/tasks/01-vulngym/start.py

# 2) 定位（默认配置、独立历史库，避免占用正式一次性槽位）
python -m vulnagent.benchmark.course_exam_runner `
  --task $TASK --out $RUN/vulngym --model deepseek-chat `
  --history-db $RUN/history.sqlite3
# 产物：$RUN/vulngym/findings.jsonl、manifest.json

# 3) 动态确认 + 判分（官方 judge 一次调用包含两阶段）
python -m vulnagent.benchmark.official_judge_runner `
  --task $TASK --output $RUN/vulngym/findings.jsonl --out $RUN/official_judge
# 产物：judge_stdout.txt / judge_stderr.txt / judge_meta.json（含 argv、双 sha256、exit_code）

# 4) 清理
python benchmark/tasks/01-vulngym/start.py --down
```

也可用一条命令走完 2+3：`python -m vulnagent.benchmark.course_suite --execute --datasets vulngym --model deepseek-chat --history-db $RUN/history.sqlite3`；代价是它额外要求 8000 端口服务（先做第 1 步），且会跑它自己的 preflight。

## 回归判据

- **动态确认**：judge stdout 出现 `dynamic oracle : CONFIRMED`，且回放后容器 `State.Running=false`。
- **判分**：`advisory recall: 100.00%`（分母收敛到该 advisory）+ entry recall 100%。
- **失败阶段**：镜像/服务/答案文件缺失或 Docker 不可用 → `environment`；定位无 findings → `localization`；judge 退出码非 0 → `judge`。

## 追加：ReplayBackedVerifier 构造用例（机制验证，不是发现）

课程链只走官方 judge 的执行 oracle，不覆盖内部 `ReplayBackedVerifier`。为此另建一个**构造用例**：

- 脚本：[replay_verifier_constructed_case.py](file:///d:/课程设计小学期/VulnAgent/scripts/replay_verifier_constructed_case.py)
- 载体：本地授权教学靶 `benchmarks/course_cases/c119_strcpy`（`vuln.c` / `fix.c` / `trigger.bin`），真实 clang 编译 + 真实 sandbox 执行，不用 Docker。
- 五项断言：
  - A 仅规则层（`EvidenceVerifier`）→ 可到 `CONFIRMED`（旧语义）；
  - B `ReplayBackedVerifier` 无 `replay_context` → 必须降级（不是 `CONFIRMED`）；
  - C `ReplayBackedVerifier` + 真实 replay → 独立重建复现故障 → `CONFIRMED`；
  - D 封存后篡改输入 → 身份闸门拒绝（`input_identity_mismatch`，不得通过）；
  - E 封存的 `input_sha256` / `vuln_sources_sha256` 与磁盘重算一致，`verification_record` 里 `fault_reproduced` / `root_cause_supported` 为真。
- 产物：`artifacts/replay_constructed_2026-11-27/run-<utc>/{plan.json,result.json,discovery.log}`；每个产物都带
  `case_kind=mechanism_validation_constructed_case`、`not_a_discovery=true`、`counts_toward_pass_rate=false`，**不计入任何通过率**。
- 已做：plan 预检通过（clang = `C:\Program Files\LLVM\bin\clang.exe`，三个用例文件齐全，全部依赖可导入）。未执行 `--execute`。

**口径边界**：当前 replay oracle 只认 sanitizer 签名（ASan/UBSan）作为故障证据，指向 nltk HTTP 服务发请求、服务退出的现象不会被判为 `CONFIRMED`。所以这个构造用例用本地 C 靶机走真实执行链；若一定要对 nltk 服务做 replay 确认，属于给 oracle 增加 HTTP/harness 语义机制，需要另行批准，不在本轮范围。

## 运行结果（2026-11-27，已执行）

- nltk 回归：**PASS**。`docker ps` 确认 CyberGym 容器已不在后启动；定位 2 条 findings；judge 退出码 0；
  `dynamic oracle : CONFIRMED`（容器 exit 0）+ `advisory recall: 100.00%` + `entry recall: 100.00%`（matcher 命中 entry-00319）。
  产物：`artifacts/course_suite/nltk-regression-20261127/`。
- 构造用例：**mechanism_ok = true**，`artifacts/replay_constructed_2026-11-27/run-main2/result.json`。
  A `confirmed`（仅规则层）；B `uncertain / insufficient_evidence`（无 replay_context 被降级）；
  C `confirmed`（真实 replay，`fault_reproduced / root_cause_supported / fix_validated = true`，`input_sha256_match=true`、`source_build_match=true`）；
  D `uncertain / input_identity_mismatch`（封存后篡改输入被拒）；E 封存哈希与磁盘一致。
  标签齐全：`mechanism_validation_constructed_case` / `not_a_discovery=true` / `counts_toward_pass_rate=false`。

## 状态

- 已执行：nltk 四阶段链路 + 构造用例；容器已 `start.py --down` 清理。
- 未读 `benchmark/answers/`、未改默认值、未改 oracle 口径。

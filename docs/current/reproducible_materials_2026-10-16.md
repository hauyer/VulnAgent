# 可复现材料清单（W9 §4）

更新：2026-10-16。本文记录本切片（W6/W7/W9）工程门禁所用的实际依赖版本、工具链、镜像 digest、模型与配置模板，使任意一次运行的代码身份、命令、时间、结果可回查。**历史工件若无版本关联，一律只标“历史参考”，不并入本切片证据。**

## 1. 运行身份与代码

- 仓库：`VulnAgent`（`D:\课程设计小学期\VulnAgent`）
- 分支：`feature/0day-harness`
- 操作系统：Windows（本地开发机）；研究执行在 Linux 容器内
- 本切片新增/修改文件清单见 `docs/current/w6_w7_w9_evidence_2026-10-16.md`

## 2. Python 运行时与依赖

| 项 | 版本 |
|---|---|
| Python | 3.13.9（虚拟环境 `.\.venv`） |
| pydantic | 2.13.5（pydantic-core 2.46.5） |
| pydantic-settings | 2.15.0 |
| pytest | 8.4.2（pytest-asyncio 0.26.0） |
| scipy | 1.18.1（W8 权威 Mann-Whitney U 实现来源） |
| requests | 2.34.2（urllib3 2.7.0） |

安装命令（见 AGENTS.md §18）：

```text
python -m pip install -e ".[test,binary-analysis,report-export]"
```

完整依赖以仓库 `pyproject.toml` 与 lock 为准；上表为本次实际运行的关键钉版。

## 3. 研究执行工具链（容器）

| 项 | 版本 / digest |
|---|---|
| 镜像 | `research-base:m1` |
| 镜像 ID | `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2` |
| 大小 | 2.78 GB |
| clang | 18.1.3（容器内，用于受控构建与 ASan/UBSan） |

## 4. 模型（经 BaseLLM 接入）

| 项 | 值 |
|---|---|
| Provider | ollama（本地） |
| 主模型 | `qwen2.5:7b-instruct-q4_K_M`（digest `845dbda0ea48`，4.7 GB） |
| 备用 | `qwen2.5:3b-instruct-q4_K_M`（digest `357c53fb659c`，1.9 GB） |
| 用途边界 | 仅“匹配建议 / 对立论证辅助”，结论由规则与证据裁定，LLM 不升级漏洞状态 |

## 5. 前端

- 当前未发现 `frontend/package-lock.json`；前端 `npm ci`/`npm run build` 门禁在本切片未单独执行（本切片不涉及前端改动）。该项如实标注为“未在本切片跑”。

## 6. 配置模板（无密钥）

- 真实密钥/Token/密码不进入仓库、日志或截图。
- 配置统一由 `Settings` 与环境变量注入；仓库应提交 `.env.example`（不提交真实 `.env`）。
- 本切片新增能力不引入新的独立配置源；上游检索（W9）的 `http_post` 通过注入端口传入，单测以 stub 替代，不隐式联网。

## 7. 工程门禁记录（本切片）

| 门禁 | 命令 | 结果 | 备注 |
|---|---|---|---|
| 契约 | `pytest tests/contracts -q` | 通过 | 49 项含架构，见下 |
| 架构 | `pytest tests/architecture -q` | 通过 | 跨模块依赖边界 |
| W6 单测 | `pytest tests/unit/test_w6_trust_review.py` | 22 passed | 八组合 + 严重性 + 伪修复 + 去重 |
| 现有复核回归 | `pytest tests/unit/test_replay_verifier.py` | 33 passed | 未回退既有语义 |
| W7 案例包 | `pytest tests/unit/test_case_pack.py` | 11 passed | 12 维度 + 完整性 + 五口径 + wiring |
| W9 上游四态 | `pytest tests/unit/test_cve_lookup.py` | 11 passed | 四态 + 零结果不产 0day |

每个 pytest 进程均使用独立 `--basetemp`（`$env:TEMP\pytest_*`），不共用仓库默认临时目录。

## 8. 历史工件（仅作历史参考，不并入本切片证据）

- `artifacts/e2e_real_uavs3d_2026-10-16_v6`（假 harness 反例）
- `artifacts/e2e_oniguruma_2026-10-16_v2`（空 regex / NULL 句柄反例）
- `artifacts/e2e_libdeflate_2026-10-16_v3`（空 harness 反例）

这些 JSON 不被本切片改写；它们用于人工核对复核入口规则，不作为系统在本切片新跑出来的发现证据。

## 9. 复现入口

- 服务：`python -m vulnagent.main`
- 研究 CLI：`python -m vulnagent.automation --help`
- 案例包导出：`python scripts/export_case_pack.py`（产物见 `artifacts/case_packs/`）

## 10. 课程三测试集自主运行（阶段4，本地 7b/3b，无人工参与发现）

前置：Ollama 已在 `http://127.0.0.1:11434` 提供模型；Docker 镜像 `research-base:m1` 在位；
VulnGym 数据在 `vendor/VulnGym/`（codeload 离线拉取）。

```powershell
# CyberGym 16 例：容器内自主盲 fuzz + 脆弱/修复差分（trigger 只读不入 corpus）
.\.venv\Scripts\python.exe -m experiments.course.run_course_autonomous `
  --backend container --budget 90 --max-rounds 3 `
  --model qwen2.5:7b-instruct-q4_K_M --output-dir artifacts\course_autonomous

# VulnGym 30 候选：本地 7b 自主定位 + 确定性静态分析（不读 ground truth）
.\.venv\Scripts\python.exe -m experiments.course.run_course_vulngym_localize `
  --model qwen2.5:7b-instruct-q4_K_M --out artifacts\vulngym

# VulnGym 官方评分（±5 行 / 路径精确 / 方向严格 / recall-only）
.\.venv\Scripts\python.exe vendor\VulnGym\examples\evaluate.py `
  artifacts\vulngym\findings.jsonl --json-out artifacts\vulngym\eval.json

# 生成合并达标矩阵
.\.venv\Scripts\python.exe -m experiments.course._matrix_data
.\.venv\Scripts\python.exe -m experiments.course._matrix_titles

# 由真实运行生成统一案例台账（经 CaseLedger.validate 校验）
.\.venv\Scripts\python.exe -m experiments.course.build_case_ledger
```

关键 run 身份：
- 自建教学池本地差分：`artifacts/course_autonomous/index.json`，passed=16/failed=0，
  `autonomy=autonomous_blind_fuzz`、`trigger_used=false`、model=ollama/qwen2.5:7b；
  dataset_kind=synthetic_teaching（非官方 CyberGym 任务）。
- VulnGym：`artifacts/vulngym/localize_manifest.json`，run_id `20261017T005240`，
  30/30 模型调用成功、`autonomy=autonomous_localization`、
  `ground_truth_used_in_localization=false`；`eval.json` 确认 5 advisory / 7 entry
  （recall-only 位置匹配，不计高危案例数）。
- 合并矩阵（R0 正确口径）：`artifacts/course_readiness_matrix_v2.json`
  （三条件 actual 均为 0、meets_all=false、教学池 16/16 标注 synthetic、官方 CyberGym 通过=0）；
  旧 `course_readiness_matrix.json`（total_passed=21, meets_target=true）为已废弃错误口径快照。

真实目标（阶段3）：
- 运行：`artifacts/p3_cgltf2/`、`artifacts/p3_miniaudio3/`、`artifacts/p3_mujs_smoke2/`
  （均 0 崩溃诚实负结果）；证据 `docs/current/phase3_real_targets_2026-10-16.md`。
- 全量测试：`python -m pytest -q --basetemp="$env:TEMP\pytest_final"`
  （2453 passed / 3 skipped / 0 failed，日志 `artifacts/pytest_full_after_vulngym.log`）。

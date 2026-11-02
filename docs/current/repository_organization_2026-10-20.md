# VulnAgent 仓库结构与主链索引

更新：2026-10-20。本页说明当前正式入口、已连通能力的边界、本机已有材料与归档位置。它是导航图，不把目录存在、旧运行日志或计划内容当成当前能力证明。

本轮文档整理将四份经全仓引用与内部链接审计确认未被引用的历史资料归位：研究综述和旧数据集目录进入 `docs/archive/` 分类目录；WP0 调用清点与 LLVM 覆盖缺口进入 `docs/05_development/`。移动前后 SHA-256 一致，未改写或删除正文。仍被旧审查、机器记录引用的文档暂留 `docs/current/`；本次未进行全量历史归档。详情见本页末尾的整理范围记录。

## 1. 当前正式主链

```text
HTTP: main.py → api/app.py:create_app → build_profile_application
CLI:  automation/cli.py → build_research_application
                          ↓
                 ApplicationServices
                          ↓
             TaskManager → Orchestrator
                          ↓
             AgentRuntime / Supervisor
                          ↓
        Pipeline.execute_stage → Agent → AgentResult
                          ↓
       shared AnalysisContext / EvidenceRepository
                          ↓
  VerificationAgent → ReviewerAgent → ReportAgent
                          ↓
             API、CLI、根目录 src/ UI
```

HTTP 和 CLI 都在 `src/vulnagent/bootstrap.py` 装配服务。研究模式从 `metadata.analysis_mode="research"` 选择同一运行时里的 Discovery 路由，不单建 Task 生命周期。根目录 `index.html`、`src/main.tsx`、`src/App.tsx` 与根目录 `package.json` 是当前 UI 的正式入口；FastAPI 同时注册根路径和 `/api` 路由。旧 `frontend/` 已完整移动到 `docs/archive/ui_prototype_pre_2026-10-20/`，不再是构建入口。

现有课程材料导入由正式 CLI `python -m vulnagent.automation --import-course-materials` 进入，使用 ApplicationServices 中同一 `CourseImportService` 和共享 Repository；旧 `experiments.course.import_existing_cases_to_ledger` 只保留兼容转发。独立进程必须使用与 API 相同的 SQLite 配置，导入只生成待验证 Candidate，不启动研究 Task。

## 2. 此前已打通的研究路径

此前的 Stage G 记录显示，该连接曾通过替代端口组合测试：

```text
AutomationDiscoveryEngine
 → 目标准入 / Harness 生成 / 真实构建产物检查
 → EpisodeRunner 或 ContainerRunner
 → FuzzResult（Evidence、故障描述、身份）
 → FuzzAgent（CANDIDATE）
 → VerificationAgent（独立复核）
 → Reviewer / Report
 → 共享上下文、证据仓库、Task 终态与 API/CLI 报告
```

重点证据入口是 [2026-10-20 作业与能力计划](course_robustness_and_discovery_plan_2026-10-20.md)及其 Stage G9 交付记录。该记录包括目标约束、预算、部分 Episode、覆盖层、验证日志和案例导入等替代端口测试；并明确没有据此宣称课程测试通过或真实目标发现。具体接线仍应沿当前源码确认。

## 3. 目录用途

| 位置 | 用途与使用规则 |
|---|---|
| `src/vulnagent/bootstrap.py` | 唯一正式应用装配根；新增能力要在这里注入。 |
| `src/vulnagent/api/`、`automation/` | HTTP 与 CLI 入口；读取同一服务图。 |
| `src/vulnagent/agents/`、`agent_runtime/`、`core/` | Agent 结果协议、路由/受限运行时与 Task 生命周期。 |
| `src/vulnagent/contracts/`、`evidence/`、`storage/` | 跨模块数据契约、证据存储和持久化适配。 |
| `src/vulnagent/automation/`、`harness/`、`execution/`、`sandbox/`、`fuzz/` | 研究执行、构建、隔离和模糊测试能力；是否正式生效须看装配与消费者。 |
| `src/vulnagent/verification/`、`report/` | 独立复核和最终报告。确认权属于 Verification。 |
| `src/`、根 `package.json`、`vite.config.ts` | 当前正式前端。`src/index.css` 将 Tailwind source scan 限定在 `src/`，避免把生成的 `artifacts/` 纳入类名扫描。页面展示 API 事实，不自己确认漏洞。 |
| `docs/current/` | 当前要求、项目目标、状态和开发计划；现行入口与历史快照由 [`README.md`](README.md) 区分。 |
| `docs/01_architecture/`、`02_protocol/`、`04_evaluation/`、`05_development/` | 架构、契约、评估方法与按日期保留的开发记录；旧记录不代表当前状态。 |
| `docs/archive/` | 过时但保留的原型、旧版本规划、团队文件和历史依据。见[归档说明](../archive/README.md)。 |
| `docs/source_materials/` | 从仓库根目录归档的课程课件提取文本；原始课程文件仍留在用户自己的课程材料目录。 |
| `artifacts/` | 本机实验、日志、重放和工程检查产物；分类导航及后续落盘规范见[artifacts 索引](../../artifacts/README.md)。旧证据有脚本/报告路径依赖，未经引用审计不要批量移动或删除。 |
| `benchmarks/`、`tests/` | 基准/教学素材与工程测试。课程测试集和 Benchmark 当前按用户安排暂缓。 |
| `vendor/`、`third_party/` | 本机已有第三方源码/数据。名称在磁盘上存在不代表已接入正式主链。 |
| `.venv/`、`node_modules/` | 工作区已有 Python/前端环境；复用，不重复安装。 |
| `artifacts/local_scratch/pytest_cache/`、`pytest_tmp/default/` | Pytest 的缓存和默认临时目录；`pyproject.toml` 固定到此处，避免在仓库根生成 `.pytest_cache/`、`.pytest-tmp/`。单独并行的测试进程仍应覆盖为各自独立的 `--basetemp`。 |

### 3.1 根目录逐项分类

下表覆盖当前根目录的长期用途。归类用于导航；它不授权清理个人配置、运行环境、证据或语料。

| 根目录项 | 分类 | 处理规则 |
|---|---|---|
| `src/`、`tests/`、`docs/`、`experiments/` | 产品源码、工程测试、当前/历史文档、研究脚本 | 生产入口与契约以 `src/vulnagent/` 为准；实验脚本不得成为唯一正式消费者。 |
| `artifacts/`、`benchmarks/`、`samples/`、`seed_cache/` | 本地证据、评估定义、演示样例、Fuzz 种子缓存 | 不为追求目录整洁移动/删除；课程测试和 Benchmark 的执行权限仍按用户安排。 |
| `vendor/`、`third_party/`、`knowledge/` | 上游/外部源码与知识资料 | 先核对许可证和调用者；目录存在不等于已接入。复用前优先找现有副本，不重复下载。 |
| `configs/`、`scripts/`、`docker/`、`deploy/` | 配置样例、维护/演示脚本、容器构建定义、部署文件 | 配置由 Settings/环境变量加载；不把本机密钥写入模板或归档。 |
| 根目录 `index.html`、`src/`、`package.json`、`vite.config.ts`、`tsconfig.json`、`package-lock.json` | 正式 Web UI 与前端构建配置 | 继续在根目录维护；已归档的 `docs/archive/ui_prototype_pre_2026-10-20/` 是旧原型。 |
| `.venv/`、`node_modules/` | 本机既有 Python 与 Node 运行环境 | 本地复用，不移动、不提交、不重复安装。 |
| `dist/`、根 `__pycache__/`、`artifacts/local_scratch/` | 构建输出、Python 字节码、测试临时内容 | 已由忽略规则/测试配置隔离；保留本机内容，需要清理时先确认无运行进程和证据用途。 |
| `.agents/`、`.vscode/`、`.preview/`、`.sessions/`、`_shots/` | Agent/编辑器设置、预览、会话和截图工作区 | 本机工作状态；不重命名或搬入文档目录。 |
| 历史空目录 `makes/`、`server/` | 本轮复核时已移除空目录 | `makes/` 原团队手册字节级匹配后保留在 `docs/archive/project_admin/`；`server/` 内无业务服务端代码，正式入口位于 `src/vulnagent/api/`，架构守卫验证 TypeScript 第二后端不存在。 |
| `artifacts/course_exam/vulngym_batch/source_cache/` | 从本地课程素材展开的上游源码缓存 | 文件保留原地；现由 `.gitignore` 排除，避免意外纳入版本控制和 Windows 长路径遍历。它不是可执行授权，也不会被本轮运行。 |

根目录关键文件也按职责保留：`README.md` 是使用入口，`AGENTS.md` 是开发规则；`pyproject.toml` / `conftest.py` 管 Python 项目与测试配置；`package.json`、`package-lock.json`、`index.html`、`vite.config.ts`、`tsconfig.json` 和根 `src/` 属于唯一正式 Web UI；`.git/` 是 Git 元数据，不手工移动；`.github/` 保存 CI 和协作模板；`.env.example` 是配置样例，实际 `.env` 是本地敏感配置并被忽略，不读取、不移动、不提交。根 `2026网络空间安全课程设计-new.md` 只是跳转到历史归档的提示页，当前依据为 `docs/current/requirements.md`。`metadata.json` 暂作为原有项目清单保留，未确认有 Python 运行时消费者，不据其能力标签推断产品能力。

根目录当前不再承载旧版方案、课件转写、前端原型和临时验证目录；相应内容分别归档到 `docs/archive/`、`docs/source_materials/`、`docs/archive/ui_prototype_pre_2026-10-20/` 与 `artifacts/` 下的分类目录。源码缓存忽略规则只覆盖明确生成的 `source_cache/` 子目录，不改变其他 `course_exam` 清单、报告和证据路径。

## 4. 已有源码与材料的可确认边界

截至本次本地盘点，仓库中有 `vendor/VulnGym`，以及 `third_party/` 下 ExploitGym、QuickJS、wasm3、mujs、microtar、libbf 等若干源码树。源码可用位置与相对明确的消费者包括：

- VulnGym：`vendor/VulnGym`，由课程适配和实验代码引用。
- ExploitGym：本机 `third_party/exploitgym`，代码含 ExploitGym 构建/任务适配入口。
- QuickJS 与 wasm3：本机保留多个修复前后源码树；代码中有对应构建适配和工程测试入口。
- microtar：本机源码和 `experiments/build_microtar_archive.py`；这能证明有实验脚本引用，不代表已成为默认 API/CLI 主链能力。
- mujs、libbf 等其余本地源码：当前只登记为本机材料；没有确认到完整的正式消费者链时，不称为“已集成”。

课程材料目录 `D:\课程设计小学期\20261013课程材料` 及下载目录没有被搬入仓库；本次仅利用已知目录清单核对仓库内路径，不读取或复制其中 `.env`、未知二进制或私人下载文件。`D:\BaiduNetdiskDownload` 未扫描。新增能力优先复用已有源码；未经用户明确要求，不运行 `pip install`、`npm ci`、`git clone` 或 `docker pull`。

本地 Docker CLI 已安装。当前会话无法打开已停止的 `com.docker.service`；本轮尝试启动本机已有 Docker Desktop 后，daemon 仍报告 `unable to start`，随后结束本轮启动的 Desktop 进程。未安装软件、拉取镜像、创建容器或运行目标；CLI 可用不能视为 daemon 可用。

## 5. 本次目录整理记录

以下是归档整理，不是删除：

- 根目录旧版本说明、旧演示说明与同类项目对比稿归入 `docs/archive/legacy_root_docs/`；原 `docs/` 根目录 V0.5/V0.6 计划归入 `docs/archive/legacy_version_plans/`。
- 旧团队手册归入 `docs/archive/project_admin/`；先前 `frontend/` 原型归入 `docs/archive/ui_prototype_pre_2026-10-20/`。
- 课件文本归入 `docs/source_materials/`。根目录 3,430 个 `verify-*` 临时重放目录和 43 个 pytest 临时目录分别移到 `artifacts/independent_verify/legacy_root_runs/`、`artifacts/local_scratch/pytest_tmp/`，文件内容保留；这两个生成目录已加入 `.gitignore`。
- Pytest 的缓存和默认临时目录已固定在 `artifacts/local_scratch/`；既有 `.pytest_cache/` 整体迁入并保留，默认运行不再在根目录生成缓存或 scratch 目录。单独并行的进程要指定不同的 `--basetemp`。
- 一个格式错误的 SeedLoop 路径下 347 个文件已保存在 `artifacts/seedloop_evolve_2026-10-15/baseline/rep0_recovered_from_root_2026-10-20/`。根目录三份旧门禁输出移至 `artifacts/engineering_gates/legacy_root_outputs/`。
- 2026-10-20 按全仓 Markdown/JSON 反向引用与文件内链接审计归位 4 份无人引用的资料：`frontier_2026-10-18_survey.md` 和 `official_datasets_catalog_2026-10-17.md` 进入 `docs/archive/` 分类目录；`wp0_call_inventory.md` 与 `llvm_cov_reachable_gap_2026-10-15.md` 进入 `docs/05_development/`。移动前后 SHA-256 一致，正文未改写；`docs/current/` 的 Markdown 文档由 40 份减至 36 份。可点击的旧路径链接未检出残留。
- Stage G7–G18 的 12 份交付报告已归入 `artifacts/reports/stage_g/`；G19–G21 新报告继续放入该目录。当前阶段索引、计划/状态页和机器记录提供最新导航与指纹。G1–G6 仍在 `artifacts/` 根目录，因为 10 月 20 日只读课程审查快照记录了这些原路径；早期迁移清单见[报告归档记录](../../artifacts/reports/reorganization_2026-10-20.md)。
- 随后对 `artifacts/` 根目录做了源码/文档/JSON 消费者引用审计：46 个无消费者引用的 `.log`/`.txt` 输出移入 `engineering_gates/legacy_root_outputs/` 或 `legacy_root_runs/{e2e,course,misc}/`，原始 SHA-256 全部一致。已引用日志、G1–G6 报告、Harness 源码和辅助脚本均保留原位。根目录文件从 82 个减到 36 个；逐文件迁移及指纹见[根级输出归档报告](../../artifacts/reports/root_outputs_reorganization_2026-10-20.md)与[机器记录](../../artifacts/engineering_gates/root_outputs_reorganization_2026-10-20.json)。未删除实验输出，也未执行新的课程测试、Benchmark 或目标。
- 将两份日期化历史 Markdown 报告移至 `artifacts/reports/`，并修复当前索引和相对链接；详情见[报告归档补充记录](../../artifacts/reports/report_files_reorganization_2026-10-20.md)。

本次文档整理的范围、指纹和检查结果见[整理记录](../../artifacts/reports/document_organization_2026-10-20.md)及[机器记录](../../artifacts/engineering_gates/document_organization_2026-10-20.json)。这只是低风险归位；其余 `current/` 历史审查尚有报告/审计快照路径依赖，本次未批量迁移。

复核路径可用下列只读方式查看：

```powershell
Get-ChildItem docs/archive -Directory
Get-ChildItem artifacts/engineering_gates/legacy_root_outputs
Get-ChildItem artifacts/independent_verify/legacy_root_runs -Directory | Measure-Object
Get-ChildItem artifacts/local_scratch/pytest_tmp -Directory | Measure-Object
```

默认 pytest 配置已通过 `tests/unit/test_verification_four_tuple.py::TestFourTuple::test_input_sha256_mismatch` 验证（1 passed）；运行后根目录 `.pytest_cache/`、`.pytest-tmp/` 均未生成，缓存和默认 basetemp 位于 `artifacts/local_scratch/`。

## 6. 后续维护约定

开发规则以仓库根目录 [`AGENTS.md`](../../AGENTS.md) 为准。新材料优先放入既有类别；只有出现清晰的长期用途时才新增目录。归档前更新链接和索引；不把旧课程要求提升为现行要求；不清理用户实验产物来追求目录“干净”。

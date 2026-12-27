# 历史文档与旧依据

本目录保存已过期但仍需追溯的计划、规范、原型和证据。移动归档只调整路径，不代表内容已按现行课程要求复核。

[AGENTS.md 主链架构重写前快照（2026-10-16）](AGENTS_before_architecture_rewrite_2026-10-16.md)保存此前的仓库规则；当前开发 Agent 应读取根目录 [AGENTS.md](../../AGENTS.md)。

`pre_2026-10-15/` 保存本次整理前的根目录 AGENTS.md、README.md、项目概述，以及旧版书面《网络空间安全与信息安全课程设计要求》全文。它们用于追溯当时的版本目标和工作假设，不再是当前课程要求或项目状态的依据。

旧书面要求原路径留有[提示页](../../2026网络空间安全课程设计-new.md)，避免历史链接直接失效。现行考核依据是用户提供的 2026-10-12《课程考核.pptx》，整理见[现行要求](../current/requirements.md)。

本次整理新增的分类：

- `legacy_root_docs/`：原仓库根目录的 V0.3/V0.4 计划、旧演示说明和同类项目 HTML；原文件彼此的相对链接按历史根目录理解。
- `legacy_version_plans/`：原 `docs/` 根目录的 V0.5/V0.6 专项计划。
- `project_admin/`：旧团队分工与协作手册。
- `ui_prototype_pre_2026-10-20/`：先前位于 `frontend/` 的旧 UI 原型。当前正式 UI 是仓库根的 `src/`，入口和路径见[项目整理图](../current/repository_organization_2026-10-20.md)。
- `research_surveys/`：按引用审计归档的研究综述。只作历史参考，不能证明当前实现能力。
- `course_materials/`：旧版公开数据集目录整理。现行课程要求仍以用户提供的 PPT 和 [`current/requirements.md`](../current/requirements.md) 为准。

其他历史资料暂保留在原目录，避免打断大量相互引用：

- [`docs/01_architecture/`](../01_architecture/)：早期架构阶段记录，读作版本史。
- [`docs/05_development/`](../05_development/) 的 WP0–WP8 落地记录、日期路线图、课程审查和 `_research/`：记录过去决策与实验，不能自动当作当前通过证明。见[开发文档索引](../05_development/README.md)。
- [`docs/06_presentation/`](../06_presentation/) 与 [`docs/07_review/`](../07_review/)：展示素材、历史审查和案例材料，使用前须核对目标版本、原始产物和课程现行口径。
- `legacy_version_plans/VulnAgent_V0.5_*.md`、`VulnAgent_V0.6_*.md`：专项设计/升级方案；标题不是包版本或验收状态。

本机独立重放目录和 pytest 临时目录已分别移至 `artifacts/independent_verify/legacy_root_runs/` 与 `artifacts/local_scratch/pytest_tmp/`，内容保留且由 `.gitignore` 排除。实验产物分类见 [`artifacts/README.md`](../../artifacts/README.md)。

整理原则：保留原始记录与用户未提交的草稿，不批量删除或改写研究结论；在入口页明确效力和日期。历史文件中的旧“课程要求”“已完成”只表示当时语境。

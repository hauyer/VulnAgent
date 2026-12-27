# JeecgBoot 运行时残留搬移记录（2026-11-17）

本记录对应治理方案 [repo_hygiene_plan_2026-11-16.md](repo_hygiene_plan_2026-11-16.md) 的 P1/P3 中的第二项：把 2026-11-07/08 在仓库根目录直接运行 JeecgBoot 目标留下的四个目录**搬出仓库，不删除**。

## 1. 搬移前后位置

| 项 | 值 |
|---|---|
| 源根 | `D:\课程设计小学期\VulnAgent\` |
| 目标根 | `D:\课程设计小学期\_vulnagent_coldstore\2026-11-17_jeecg_runtime_leftover\` |
| 方式 | `Move-Item`（同卷重命名，不经过复制；`robocopy` 在本机 PATH 中不可用） |
| 执行时间 | 2026-11-17 |

逐目录对应：

| 原路径 | 目标路径 | 文件数 | 字节数 |
|---|---|---|---|
| `BOOT-INF/` | `.../2026-11-17_jeecg_runtime_leftover/BOOT-INF/` | 1 | 20,207,930 |
| `config/jeecg/` | `.../2026-11-17_jeecg_runtime_leftover/config/jeecg/` | 202 | 1,294,991 |
| `cache/` | `.../2026-11-17_jeecg_runtime_leftover/cache/` | 2 | 3,849 |
| `logs/` | `.../2026-11-17_jeecg_runtime_leftover/logs/` | 7 | 418,604 |
| **合计** | | **212** | **21,925,374（≈20.91 MiB）** |

搬移后源端 `BOOT-INF/`、`config/jeecg/`、`cache/`、`logs/` 均不存在；`config/` 目录本身保留（搬移后为空，Git 不记录空目录，未做删除）。

## 2. 逐目录 SHA-256 摘要与比对结论

摘要算法：对目录内每个文件取 `SHA256`，按"相对路径 + 哈希"排序后用换行拼接，再对该文本取 `SHA256`。搬移前在源端计算，搬移后在目标端用同样方法重算。

| 目录 | 文件数 | 搬移前摘要 | 搬移后摘要 | 结论 |
|---|---|---|---|---|
| `BOOT-INF` | 1 | `afac98580f28fea66615903394c53a6f111c8827c925dfcaba1e266d94f504f1` | 同左 | 一致 |
| `config/jeecg` | 202 | `cc5348f7df923d999f7a273a3902ee17d8fc80996f9a2dfaf525e76c6a5da7d7` | 同左 | 一致 |
| `cache` | 2 | `5d2a01c21c13a5a88f455f2220f0806e7ff5edc734c606a087cb2d2bc537da93` | 同左 | 一致 |
| `logs` | 7 | `802a1a57ebcc2a862179634326b344e6be109feb82db605838122db2fc07ccea` | 同左 | 一致 |

**逐文件比对**：搬移前 212 行清单与搬移后 212 行清单做 `Compare-Object`，差异为 0；即每个文件的相对路径与 SHA-256 都逐一相同。搬移后源端为空、目标端 212 个文件齐全。

## 3. 这些目录是什么（搬移依据）

- `BOOT-INF/lib/jimubi-spring-boot4-starter-2.5.6.1.jar` 与 `artifacts/cnvd_hunt_java_2026-11-07/runtime/jars/jimubi-starter.jar` **SHA-256 完全一致**（`C2CE47F1…C2F3`），说明根目录这份是目标运行时解包产生的副本。
- `config/jeecg/code-template-online` 是 JeecgBoot 代码模板；`cache/` 是 ehcache 磁盘缓存；`logs/` 是 Spring Boot 启动日志（`AjReport`、Hibernate Validator）。
- 四者时间戳集中在 2026-11-07 13:43 至 2026-11-08 13:45，与 `cnvd_hunt_java_2026-11-07` 的运行时段一致。
- 仓库代码、测试、文档、脚本对这些路径零引用（`git grep -E "jimubi|BOOT-INF|jeecg"` 在 `src/tests/docs/scripts/experiments/configs/benchmarks` 无命中）；四目录受控文件数均为 0。

## 4. 恢复方式

同卷反向移动即可，内容未做任何改写：

```powershell
$src = 'D:\课程设计小学期\_vulnagent_coldstore\2026-11-17_jeecg_runtime_leftover'
Move-Item "$src\BOOT-INF"    'D:\课程设计小学期\VulnAgent\BOOT-INF'
Move-Item "$src\config\jeecg" 'D:\课程设计小学期\VulnAgent\config\jeecg'
Move-Item "$src\cache"       'D:\课程设计小学期\VulnAgent\cache'
Move-Item "$src\logs"        'D:\课程设计小学期\VulnAgent\logs'
```

恢复后可用第 2 节摘要值复核。

## 5. 边界声明

- 本次未删除任何文件，未执行 `git add`/`rm`/`commit`/`checkout`/`clean`/`reset`。
- `artifacts/submission_2026-11-07/` 未改动：搬移前后对全部 200 个文件（含 14 个 zip）逐一比对，SHA-256 与 mtime 完全一致。
- 本次未触碰 `artifacts/cnvd_hunt_*`，其与报送材料的对应关系仍待确认。
- `.gitignore` 新增的 `/BOOT-INF/`、`/cache/`、`/config/jeecg/`、`/logs/`、`/tmp_zip/`、`/.tmp_analysis/` 仅为忽略规则，不改动任何已跟踪文件；已跟踪文件总数保持 15,098。

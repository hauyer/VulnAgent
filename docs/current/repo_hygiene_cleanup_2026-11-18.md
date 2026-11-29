# 仓库与盘符根清理记录（2026-11-18）

两块的清理结果：`D:\` 根已无本项目残留；`artifacts/` 从 **32.58 GB / 1,233,091 文件** 降到 **25.59 GB / 1,109,726 文件**。

## 一、`D:\` 根目录残留

### 1.1 确认写入方已停

最新活动为 2026-11-17 20:14:57；清理时（2026-11-18 10:36）已空闲约 14 小时，近 180 分钟内 0 个文件变更，无进程占用。

### 1.2 删除内容（回收站，可恢复）

| 对象 | 条目 | 文件数 | 字节 |
|---|---:|---:|---:|
| `_va_*` 目录 | 46 | 13,977 | 950,136,325 |
| `_va_*` 根脚本 | 8 | 8 | 11,025 |
| `D:\app`（`disk\upload` 空目录树） | 1 | 0 | 0 |
| `D:\tmp`（`ws` 空目录 + 重新生成的 `out_harness.c`） | 1 | 1 | 31 |
| 合计 | 56 | 13,986 | 950,147,381（≈906 MB） |

清理后 `D:\` 根仅剩用户自有内容、系统目录与明确排除项（`DockerData`、`models`、`seed_materials`、`tmp_s2_smoke`、课程材料等）。

### 1.3 根因与修复

根因不是某处"相对路径被解析到盘符根"，而是**约束冲突下的操作选择**：

1. `artifacts/` 参与 `code_tree_hash` 之外的工作树哈希，仓库根目录下的 pytest 产物会改变 checkpoint identity，使 resume 变成 `identity_mismatch:code_tree_hash`（`pyproject.toml:55-62`）。
2. `conftest.py:pytest_configure` 只拒绝"位于仓库工作树内"的 `--basetemp`。
3. 于是 `D:\_va_tmp_*` 因为"在仓库外"被放行，落在了盘符根；`_va_*_ws` 是同一会话在 `D:\` 用 `workspace=Path(".")` 的临时脚本产生的编译工作区。

修复（只改 `conftest.py` 一处，不动测试）：

```text
conftest.py:pytest_configure
+ 盘符根（D:\）及其直接子目录（D:\_va_tmp_x）一律拒绝 --basetemp，
+ 提示改用 $env:TEMP\vulnagent-pytest 或省略 --basetemp。
```

逻辑已验证：`D:\_va_tmp_p5a` → 拒绝；`%TEMP%\pytest-of-x` → 放行；`D:\tmp\ws`（二级目录）→ 放行。

## 二、`artifacts/` 工作区清理

### 2.1 判断口径

只删除**同时满足**以下条件的目录：

1. 位于 `workspace/` 之下，且其 run 目录已有导出物（`episodes.json`、`run_identity.json`、`conclusion.md`、`verdict.json`、`report.md` 至少一项）；
2. 属于可重建类型：`src/`（目标源码副本）、`build/`、`build-v0/`、`buildtree-fixed/`、`manual_build/`、`.vulnagent-host-readback/`（容器回读缓存）；
3. 路径未被任何受控文件引用（既不是引用目标，也不是引用路径的祖先）；
4. 不属于红线目录：`e2e_*`、`course_exam`、`_quarantine`、`independent_verify`、`case_factory_2026-11-06`、`experiments`、`local_scratch`、`test_runs`、`.pytest-tmp-r17-final`；
5. 全部 410 项均与 `git ls-files` 无交集（删除前校验为 0 命中）。

### 2.2 删除结果

| 项 | 数值 |
|---|---:|
| 删除目录 | 410 |
| 计划体积 | 7,161.6 MB |
| 计划文件数 | 123,365 |
| 失败重试 | 77 项因只读 `.idx` 失败，清除只读属性后全部成功 |

按顶层来源：`research_runs` 100 项 / 3,607 MB，`research` 275 项 / 3,117 MB，其余为 `vvdec`/`libyaml`/`uavs3d` 等 longhaul 与 `p3_*` 工作区。

### 2.3 因"被引用"而保留

| 路径 | 引用位置 |
|---|---|
| `artifacts/research/workspaces/9c761706c9164f488933/workspace/src` | `experiments/taint_recall_cases.json:51`、`.trae/specs/AUD-18`、`AUD-19` |
| `artifacts/research/workspaces/515ae4e24e994a3ca75f/workspace/src` | `.trae/specs/REACH-JUDGE/spec.md:88,156,174` |
| `artifacts/libmspack_longhaul_2026-10-15/workspace/src` | 同上系列台账 |

另外，`artifacts/independent_verify/MANIFEST.md` 逐文件登记了 `verify-*/…/workspace/build-v0/*` 与 `.vulnagent-host-readback/*` 的 SHA-256，因此 `independent_verify` 与 `case_factory_2026-11-06` 整体排除；`docs/current/w2_w0_evidence_2026-10-16.md:53` 明确把 `build-v0/` 作为不可变证据快照，相关 e2e/实验目录也未被包含。

### 2.4 `vulnagent.db`

- 判定：**活跃运行库**（4 张表：`contexts` 1,279 行、`evidence` 13,273 行、`tasks` 1,353 行、`task_leases` 6 行；最后写入 2026-11-17 22:23），不是历史库。
- 体积来自真实数据：`contexts.payload` 平均 256 KB、最大 11.3 MB，属 checkpoint 恢复所需。
- 处置：只做 `VACUUM`，**未删除任何行**。395.5 MB → 392.5 MB（回收 3.0 MB），`freelist_count` 归零，`PRAGMA integrity_check = ok`。备份留在 `%TEMP%\vulnagent_cleanup_20261118\vulnagent.db.bak`。

## 三、最终数字

| 指标 | 清理前 | 清理后 |
|---|---:|---:|
| `artifacts/` 体积 | 32.58 GB | **25.59 GB** |
| `artifacts/` 文件数 | 1,233,091 | **1,109,726** |
| `artifacts/` 下 `workspace` 目录 | 559 | 559 |
| `artifacts/research/workspaces/` 工作区 | 156 | 156 |
| D 盘可用 | 334,401 MB | **341,776 MB** |
| 受控文件数 | 15,098 | 15,098 |
| `submission_2026-11-07` | 200 文件 / 14 zip | 逐文件 SHA-256 与 mtime 差异 **0** |

## 四、未做与待确认

- 未动 `cnvd_hunt_*`（约 5.3 GB）——与你此前"先确认与报送材料对应关系"的约定一致。
- 未动 `course_exam`（9.85 GB）——CLI 默认历史根且有 601 个受控交付文件。
- 未动 18 个 `e2e_*`、`seedloop_evolve_2026-10-15`、`taint_recall_2026-11-05`、`third_party/` 对照源码、`.trae/specs/`、`.tmp_analysis/`。
- `artifacts/vulnagent.db` 的行级归档需要单独的保留期策略（哪些 task 可淘汰），本轮未做。

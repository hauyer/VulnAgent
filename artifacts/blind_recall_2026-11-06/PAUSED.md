# AUD-26 盲测召回 — 暂停记录

暂停时间：2026-11-06（Asia/Shanghai），按用户指示立即停止。

## 已经跑到哪一步

1. **配置冻结（已完成）**：`blind_config.json` + `frozen.sha256` 在跑前落盘并记哈希。
   - config sha256：`DC3B0335BE31395A913D9023CCFE559B36E8B327776AA8ACAB8BC3915415CFFA`（暂停时复核一致）
   - runner sha256：`3629C90C8D3583687E092766CFCF7D17CD8C0AE8AAC9CA5D064415F18AE170BC`（暂停时复核一致）
   - 配置不含任何 ground truth 文件名/函数名/行号；仅含源码目录、快照 ID、fuzz 入口 `LLVMFuzzerTestOneInput`。
2. **两个目标的盲测运行（已完成）**：正式静态 taint + 现有 triage，默认 `TaintCaps`，全项目 scope（`scope_files=null`）。
   - `arvo-1972`（libxml2，git `e905f08`）：`status=budget_exhausted`，`reason=taint_budget_exhausted:max_global_flows`，`truncated=true`，`paths=0`，`locations=0`，`leads=0`；counters：functions_analyzed=644，steps=2830；耗时 parse 41.61 s / total 388.79 s。
   - `arvo-65393`（quickjs，git `2ee6be7`）：`status=budget_exhausted`，`reason=taint_budget_exhausted:max_path_len`，`truncated=true`，`paths=0`，`locations=0`，`leads=0`；counters：functions_analyzed=494，steps=323；耗时 parse 17.51 s / total 34.32 s。
   - 两次均满足 `budget_exhausted ⇒ paths==()`；triage 均为 `not_applicable`。
3. **失败归因诊断（部分完成）**：
   - `arvo-65393`：已完成，见 `diagnostics_arvo-65393.json`。真值函数 `add_gc_object` 从入口可达（`reachable_from_entry=true`），定义于 `quickjs.c`；该函数 `direct_sink_count=0`，真值行 `list.h:51` 不注册为 sink（写发生在宏内、头文件行无函数事实）。
   - `arvo-1972`：**未完成**。脚本 `diagnose_blind.py arvo-1972` 两次运行超时（>5 min / >7 min）后被停止，未产出 `diagnostics_arvo-1972.json`。盲测运行本身的正文已落盘（`run_arvo-1972.json`），缺失的只是“可达性 + sink 是否登记”的诊断。
4. **报告与比对结果文件**：尚未写（`report_aud26.md`、最终 `verdict.json` 均未生成）。
5. **提交**：无任何 `git add`/commit；本轮文件原样留在工作区（未暂存、未提交）。

## 有没有 lead 结果

**没有。** 两个目标的 lead 集均为 0 条、sink 位置 0 个，因此真值行既不在 lead 集，也无法计算名次（`exact/function/file/miss` 只能是 `miss`，且失败原因目前归类为“路径被 cap 截断”，不是“不在作用域 / sink 未登记 / 源不可达”）。

已确认的旁证：quickjs 的诊断表明除 cap 外还存在独立缺陷——真值 sink 根本没登记（`add_gc_object` 的直接 sink 数为 0）。

## 进程 / 容器状态

- 已停止：两个残留的 `diagnose_blind.py arvo-1972` Python 进程（PID 49876、66084）。
- 提取源码时只创建过**停止态**容器（`docker create` + `docker cp`），未启动、未拉镜像、未重启 Docker；这些容器已全部 `docker rm` 删除。
- 当前 `docker ps` 只剩 `buildx_buildkit_default`；未触碰任何 campaign 容器。
- 已产出的中间产物全部留在 `artifacts/blind_recall_2026-11-06/`：
  `blind_config.json`、`frozen.sha256`、`run_blind.py`、`run_arvo-1972.json`、`run_arvo-65393.json`、`truth.json`、`diagnose_blind.py`、`diagnostics_arvo-65393.json`。
- 提取的源码树在 `artifacts/_blind_src_2026-11-06/`（libxml2 / quickjs，均带 `.git`），未提交、未删除。

## 还剩什么

1. `arvo-1972` 的归因诊断：确认 `xmlSnprintfElementContent` 是否从入口可达、真值行是否为已登记 sink。现有脚本在该目标上过慢，续跑前需要先定位慢点（`index_from_ingest_and_map` 在构造索引时仍会做 taint，需改用更轻的符号/调用图路径，或只做 `program_map.symbols + _reachable_names`）。
2. 写比对脚本/`verdict.json`：用 `truth.json` 与 `run_*.json` 机械产出 `exact/function/file/miss` 与名次（当前必然 miss、名次为空）。
3. 写 `report_aud26.md`：现状已足以写“首轮盲测 0 lead，cap 截断”的结论；补完 libxml2 归因后再定稿。
4. 若要提交：仅按显式路径 `git add artifacts/blind_recall_2026-11-06/<file>`，不要 `-A/-u`，不要带入 `_blind_src_*` 源码树与 campaign 产物。

## 续跑命令

```powershell
# 复核冻结哈希（应与 frozen.sha256 一致）
Get-FileHash artifacts\blind_recall_2026-11-06\blind_config.json -Algorithm SHA256
Get-FileHash artifacts\blind_recall_2026-11-06\run_blind.py -Algorithm SHA256

# 复现两个盲测运行（不需要 Docker，纯静态）
.venv\Scripts\python.exe artifacts\blind_recall_2026-11-06\run_blind.py arvo-1972
.venv\Scripts\python.exe artifacts\blind_recall_2026-11-06\run_blind.py arvo-65393

# 已知目标上会超时；续跑前先修慢点
.venv\Scripts\python.exe artifacts\blind_recall_2026-11-06\diagnose_blind.py arvo-1972
```

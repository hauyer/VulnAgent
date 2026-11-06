# AUD-22 Tasks

1. [x] 落盘 spec / tasks / checklist / progress（先于代码）。
2. [x] `taint_triage.py`：新增 `cross_function_edges`（§3.1）、`danger_rank` / `source_rank`（§3.2）、完整排序键（§4）、`rank` 字段；不改抑制逻辑。
3. [x] `taint_triage.py` 的 `TriageLead.to_dict` 输出新字段与 `ranking` 定义段。
4. [x] `experiments/taint_recall_eval.py`：输出 ground-truth 位置的 `rank` / 总数；结果写入 `results_aud22/`。
5. [x] 定向测试：排序键可复算、同 digest 稳定、路径/位置集合不变、AUD-21 前 12 位置仍存在。
6. [x] 重跑 A / A2 / B / C / 基线，记录名次（尤其 4/4 exact 的 rank）。
7. [x] 基线新前 12 条逐条对源码判定（N=12），记录“是否更有信号”。
8. [x] 写 `report_aud22.md`；回查命令。
9. [x] 定向测试 + 删临时脚本。
10. [ ] 显式路径提交（code / docs+artifacts 分开），贴 staged 清单。

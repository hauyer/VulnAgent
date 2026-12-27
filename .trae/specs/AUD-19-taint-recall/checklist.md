# AUD-19 Checklist

## 冻结项（跑前）
- [x] ground truth 三案例 file:line + 源码片段 + 日志出处已落盘
- [x] 四档判定 `exact` / `function` / `file` / `miss` 已写死
- [x] “无排序 ⇒ 只报集合命中，禁止现造排序”已写死
- [x] 入口/scope 规则已写死（A/B/C 文件内全函数；A 追加真实入口；libarchive 用冻结 basis/scope）
- [x] libarchive 明确不构造 ground truth（无 ChangeLog / CVE 映射 / 崩溃日志）

## 执行
- [x] 无 `docker pull` / 无联网 / 无装包
- [x] 未修改 `src/vulnagent/research/` 任何文件
- [x] 未触碰 `harness_gen.py`、`tests/unit/test_harness_lifecycle.py`
- [x] 每个数字可在 `results/*.json` 或 `run.log` 回查
- [x] `miss` 未改写为 guarded / function

## 交付
- [x] `report.md` 含结论、ground truth 表、每案例依据、四档汇总、基线、遗留
- [ ] 提交前贴 `git diff --cached --name-only`
- [ ] code / docs+artifacts 分开提交
